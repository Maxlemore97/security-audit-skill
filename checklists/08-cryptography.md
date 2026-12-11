---
id: CRYPTO
title: Cryptography & Secure Communication
version: 1.1
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: Any code that encrypts/decrypts, hashes or MACs for security, signs/verifies, generates security-relevant random values (keys, IVs, tokens), stores or loads key material, or opens/configures TLS connections (clients included) - in practice almost every networked project.
course_refs: L01 s.26 (Planet Poker); L03 s.12 K3 (insecure randomness, weak encryption); L05 s.26-27; L06 s.8-9, s.12-14, s.20, s.23-29; L07 s.5-68 (JCA, JSSE, appendix); Lab 7 (SLCrypt); L04 App s.3-11, P3 s.39; L09 s.24 + Lab 9 Task 3 (AES-GCM card data); L10 FunnyMoney (T5, T12, R11-R14); Exam Q2e, Q4c, Q5
standards: OWASP A04:2025 Cryptographic Failures (A02:2021); OWASP ASVS 5.0 V11 Cryptography, V12 Secure Communication, V13.3 Secret Management (4.0 V6, V9); NIST IR 8547 (final 2026-10-27), FIPS 203/204/205, SP 800-227, CSWP 39; CWE-208, CWE-295, CWE-297, CWE-319, CWE-321, CWE-323, CWE-326, CWE-327, CWE-328, CWE-329, CWE-330, CWE-338, CWE-347, CWE-353, CWE-757, CWE-916
---

# Cryptography & Secure Communication

## Mindset
The course files crypto mistakes under Kingdom 3 *Security Features* and names the root cause directly: "Even when using the predefined security functions … it's still easy to make mistakes, e.g., using short key lengths, re-using initialization vectors, using wrong cipher modes, using insecure random number generators" (L07 s.7, L03 s.12). Libraries keep broken algorithms "for backward compatibility", and several defaults are insecure: `Cipher.getInstance("AES")` is ECB and `"RSA"` is PKCS#1 v1.5. So the auditor reviews *how* a proven library is configured and called, not only *which* library is used. Home-made algorithms or protocols are never acceptable ("Don't invent or implement your own cryptographic algorithms or secure communication protocols!", L07 s.53). Encryption without integrity is never secure (L07 s.25/s.56), and a failed integrity check must stop processing (Fail Securely, L06 s.12). Nothing that arrives together with the ciphertext may set the security policy: algorithm names, integrity mode, IVs and certificates are untrusted input (L06 s.29, Lab 7). Keys are the only secret, and "hiding a secret such as a cryptographic key in a code binary is virtually impossible" (L06 s.27). Key generation, storage and separation from the protected data therefore matter as much as the algorithm.

## Hunting method
1. **Inventory every cryptographic construct.** Start from `reference/languages/<lang>.md` § "Cryptography & randomness" and § "Secrets & configuration".
   - Grep case-insensitively for `encrypt|decrypt|cipher|aes|gcm|cbc|ecb|\bdes\b|desede|rc4|chacha|rsa|oaep|pkcs1|sign|verify|hmac|\bmac\b|digest|hash|md5|sha-?1|random|nonce|\biv\b|salt|kdf|pbkdf|scrypt|argon|hkdf|keystore|truststore|secretkey|privatekey|ssl|tls|x509|certificate|trustmanager|hostnameverifier|verify\s*=|insecure`.
   - Also look for key files (`*.pem *.key *.p12 *.pfx *.jks *.keystore *.der`, `-----BEGIN`).
   - Record each hit: file:line, primitive, exact algorithm/mode/padding string, key source, IV/nonce source and **purpose**.
2. **Classify the purpose of each hit.**
   - Security uses: confidentiality, integrity/authenticity, generating keys/IVs/tokens, transport.
   - Non-security uses: checksums for deduplication, ETags, cache keys, sharding, row IDs, UI shuffles, test fixtures.
   - Only security uses can fail CRYPTO checks. Note non-security uses as evidence or as info.
3. **Trace each data-protection flow end to end.**
   - Encrypt side: key, IV, mode, tag/MAC, serialized format (header, version, key id).
   - Decrypt/verify side: parse header, choose algorithm, verify MAC/tag/signature, decrypt, release plaintext.
   - Read every failure branch: `catch`, `false` from `verify`, a tag mismatch.
4. **Follow the key lifecycle:**
   - generation (CSPRNG/KeyGenerator, or a literal/password)
   - storage (code, config, repo, DB, file with permissions, KeyStore/KMS/HSM)
   - loading, and any logging or printing
   - purpose separation (encryption key vs MAC key)
   - rotation and versioning
5. **Enumerate TLS endpoints.**
   - Inbound servers: framework TLS config, `server.ssl.*`, proxy configs committed to the repo.
   - Every outbound client: HTTP clients, DB/LDAP/SMTP/AMQP/Redis drivers, gRPC, WebSocket, raw sockets.
   - Check validation flags, hostname verification, minimum protocol version, cipher lists and mTLS.
   - Check for plaintext URLs (`http://`, `ldap://`, `sslmode=disable`) that carry sensitive data.
6. **Inventory sensitive data at rest:** cards/PAN, IBAN, national IDs, health data, API keys, refresh/reset tokens, recovery codes. For each, note how it is persisted: application-level encryption, hash, or plaintext.
7. **Check manifests and security config.**
   - Deprecated crypto libraries: `pycrypto`, `crypto-js`, `mcrypt`, old Bouncy Castle.
   - Overrides: `java.security`, `jdk.tls.disabledAlgorithms`, OpenSSL `CipherString`/`@SECLEVEL=0`.
8. **Decide every check** (`pass` / `fail` / `partial` / `na` / `not_verified`).
   - Give file:line evidence and the exact algorithm string.
   - Use `na` only when the construct does not exist (e.g. no RSA means CRYPTO-11 is `na`).
   - When the relevant config lives outside the repo (TLS at the load balancer, KMS policy), use `not_verified` and state the assumption.

## Checks

### CRYPTO-01 — TLS certificate and hostname validation never disabled

- **Classification:** Kingdom K3 Security Features · STRIDE S, I, T · CWE-295, CWE-297 · OWASP A04:2025 (A02:2021), A07:2025 (A07:2021) · typically a *bug*. It is a *flaw* if the design gives users or config an option to skip verification.
- **Tier:** P1 — disabled cert validation: grep-able, high impact
- **Course:**
  - JSSE checks only that the certificate chains to the truststore. Per the course, hostname/CN, validity period and revocation "have to be done by the programmer" (L07 s.38-39 notes, s.51 notes).
  - Don't let users click through certificate warnings; about 50 % do (L06 s.25).
  - L10 FunnyMoney T12/T13 (MITM with a fake certificate) leads to R11: "strictly verifies the authenticity of the banking server without giving the user the option to circumvent this" plus certificate pinning.
  - Self-signed certificates train users to accept spoofed ones (L04 App s.3-4).
  - `[added]` JDK caveat: current JDKs' default PKIX TrustManager does check expiry.
    - Raw `SSLSocket`/`SSLEngine` do **not** verify the hostname unless `SSLParameters.setEndpointIdentificationAlgorithm("HTTPS")` is set.
    - `HttpsURLConnection` and `java.net.http.HttpClient` do verify it.
    - Revocation checking is off by default.
    - Verify against the target JDK.
- **Applies when:** the code opens TLS connections as a client (HTTP APIs, webhooks, DB/LDAP/SMTP/AMQP drivers, gRPC, raw sockets) or accepts client certificates.
- **Look for:**
  - Trust-all validators:
    - empty `checkServerTrusted`
    - `getAcceptedIssuers` returning `null`
    - validation callbacks returning `true` whatever the errors are
  - Hostname checks disabled:
    - verifiers returning `true`, `check_hostname = False`
    - `NoopHostnameVerifier`, `ALLOW_ALL_HOSTNAME_VERIFIER`
    - `checkServerIdentity` returning `undefined`
    - `-Djdk.internal.httpclient.disableHostnameVerification` `[added]`
  - Global switches:
    - `verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`
    - `InsecureSkipVerify: true`, `CURLOPT_SSL_VERIFYPEER`/`VERIFYHOST` set to 0, `SSL_VERIFY_NONE`
    - `curl -k`/`--insecure` in shipped scripts
  - DB/broker drivers that encrypt without verifying `[added]`:
    - PostgreSQL `sslmode=require|prefer|allow` (only `verify-full` checks the host)
    - MySQL `sslMode=REQUIRED|PREFERRED` (use `VERIFY_IDENTITY`)
    - MSSQL `trustServerCertificate=true`
    - MongoDB `tlsAllowInvalidCertificates=true` / `tlsInsecure=true`
  - Raw TLS sockets (`SSLSocketFactory.createSocket`, OpenSSL `SSL_connect`) with no hostname check: no endpoint identification, no `SSL_set1_host`, and no manual SAN/CN comparison against `getPeerCertificates()`.
  - User or config toggles: `allowInsecure`, `ignoreCertErrors`, `trustAll`, `skipVerification` (L06 s.24-25).
  - "Accept on first use" logic, or truststores loaded from attacker-influenced paths.
  - Mobile or high-value clients without pinning where the threat model asks for it (L10 R11).
- **Language hints:**
  - Java: `X509TrustManager` with empty `checkServerTrusted` · `HostnameVerifier` / `(h, s) -> true` · `HttpsURLConnection.setDefaultHostnameVerifier(` · `sslContext.init(null, trustAllCerts, …)` · Apache HttpClient `NoopHostnameVerifier.INSTANCE`, `TrustAllStrategy`, `TrustSelfSignedStrategy` · OkHttp `hostnameVerifier { _, _ -> true }` · raw `SSLSocket` without `params.setEndpointIdentificationAlgorithm("HTTPS")`.
  - Python: `requests.*(…, verify=False)`, `session.verify = False` · `httpx.Client(verify=False)` · `ssl._create_unverified_context()` · `ctx.check_hostname = False` · `ctx.verify_mode = ssl.CERT_NONE` · `urllib3.disable_warnings(` · aiohttp `ssl=False`.
  - Node: `rejectUnauthorized: false` · `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'` · `checkServerIdentity: () => undefined` · `new https.Agent({ rejectUnauthorized: false })` (axios `httpsAgent`).
  - Go: `&tls.Config{InsecureSkipVerify: true}` · custom `VerifyPeerCertificate` / `VerifyConnection` returning `nil` without verifying.
  - .NET: `ServicePointManager.ServerCertificateValidationCallback += (…) => true` · `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator` · `ServerCertificateCustomValidationCallback = (…) => true` · a `RemoteCertificateValidationCallback` that ignores `SslPolicyErrors`.
  - C/OpenSSL/curl: `SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, …)` · no `SSL_get_verify_result(ssl) == X509_V_OK` check · no `SSL_set1_host` / `X509_VERIFY_PARAM_set1_host` · `curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L)` / `CURLOPT_SSL_VERIFYHOST, 0L`.
  - PHP/Ruby: `CURLOPT_SSL_VERIFYPEER => false` · `stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]])` · `OpenSSL::SSL::VERIFY_NONE`.
- **Pass criteria:**
  - Every TLS client verifies the chain against a legitimate truststore (system roots or a dedicated PKCS12 truststore) **and** the hostname (SAN).
  - No production code path, flag or user option disables this.
  - Raw sockets add hostname verification explicitly.
  - Pinning or mTLS is present where the threat model requires it.
- **Verify before reporting:**
  - Is the insecure code reachable in production? Code only in `src/test`, a dev profile that cannot be enabled in prod, or a local CLI helper does not count. If the flag is conditional (`if DEBUG`), check how deployment sets that variable.
  - Does the channel carry something worth attacking? Examples: credentials, tokens, personal data, payment status, updates.
  - Is the target only `localhost` or a Unix socket?
  - A custom TrustManager that *delegates* to the default one and adds pinning is a strength, not a finding.
- **Secure pattern:**
  - Keep library defaults, which verify.
  - For a private CA, load the CA into a dedicated truststore instead of disabling checks: `TrustManagerFactory.getInstance("PKIX").init(trustStore)`, `verify="/path/ca.pem"`, `tls.Config{RootCAs: pool}`.
  - For raw `SSLSocket`: `SSLParameters p = s.getSSLParameters(); p.setEndpointIdentificationAlgorithm("HTTPS"); s.setSSLParameters(p);`.
  - Pin the server key for high-value mobile/API clients (L10 R11).
- **Insufficient fixes / anti-patterns:**
  - "Trust self-signed in dev only" flags that leak into prod.
  - Catching the handshake exception and retrying without verification (fail-open, L06 s.12).
  - Checking only that *a* certificate is present.
  - Comparing the CN with `contains`/`endsWith`.
  - Letting users accept the warning (L06 s.25).
- **Rating hints:**
  - Likelihood is high when the client crosses untrusted networks (Internet, mobile, public Wi-Fi), because MITM tooling automates it. It is medium for internal service-to-service traffic, where the attacker first needs a network position (L06 s.8-9).
  - Impact follows the data. With credentials, tokens or payment data the risk is usually **High**. It is Critical if the channel protects software updates or admin credentials.
- **Fix constraints (for remediation tasks):**
  - Environments with private CAs must keep working: ship the CA as a trust anchor rather than skipping validation.
  - Check that SANs of existing server certificates are correct before enabling hostname checks.
  - Regression tests: a server with an untrusted cert and a server with a wrong hostname must both fail the handshake, and the legitimate server must succeed.

### CRYPTO-02 — TLS on every sensitive channel with secure versions and cipher suites

- **Classification:** Kingdom K3 Security Features (weak encryption) · STRIDE I, T · CWE-319, CWE-326, CWE-327, CWE-757 · OWASP A04:2025 (A02:2021) · a *bug* when misconfigured, a *flaw* when internal hops are designed as cleartext.
- **Tier:** P1 — cleartext channels and old TLS, ASVS L1
- **Course:**
  - Requirement "Communication must be done over a cryptographically protected channel" (L02 s.9).
  - JSSE defaults are "secure": TLS 1.2/1.3, TLS 1.0/1.1 disabled, SSL 2/3 unsupported, and the client "offers only strong cipher suites" (L07 s.32-37).
  - `SSLContext.getInstance("TLSv1.2")` sets the *highest* version; `setEnabledCipherSuites(new String[]{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"})` restricts suites; `setNeedClientAuth(true)` gives mutual TLS (L07 s.44-52).
  - Secure by Default: TLS libraries support only secure versions and suites, so don't override them (L06 s.20).
  - Downgrade TLS 1.2 to SSL 3.0 (POODLE) is a Fail Securely violation (L06 s.14). K3: protocols keep DES/RC4/MD5 for compatibility (L03 s.12).
  - Defense in depth: encrypt internal traffic too (L06 s.8-9).
  - Disable SSL 2.0/3.0 and weak suites, and don't keep the same resources reachable via `http://` (L04 App s.3-5, s.11).
  - L09/Lab 9: the REST API is HTTPS-only (`server.ssl.enabled-protocols=TLSv1.3`, no HTTP port). An HTTP-to-HTTPS redirect "does not make sense" for an API.
- **Applies when:** the system sends or receives credentials, tokens, personal or payment data, or integrity-relevant commands over any network, including internal ones.
- **Look for:**
  - Cleartext transport of sensitive data:
    - `http://`, `ws://`, `ftp://`, `ldap://`, SMTP without STARTTLS
    - opportunistic STARTTLS (SMTP/IMAP/LDAP) that silently falls back to cleartext: nodemailer `secure: false` without `requireTLS: true`, or `ignoreTLS: true`. A04:2025 lists STARTTLS among protocols to avoid; use implicit TLS (RFC 8314) or *enforced* STARTTLS `[added]`
    - `useSSL=false`, `sslmode=disable`
    - raw `Socket`/`ServerSocket`/`net.createServer` for sensitive protocols
    - internal calls in plaintext "because the network is trusted"
  - Weak protocol versions:
    - `SSLv2|SSLv3|TLSv1(\.0|\.1)?\b|TLS1_0|TLS1_1|VersionTLS10|VersionTLS11|Tls11|PROTOCOL_TLSv1|TLSv1_method`
    - `setEnabledProtocols(`, `minVersion`, `ssl_protocols`, `SSLProtocol`
    - removals from `jdk.tls.disabledAlgorithms`
  - Weak suites: cipher strings with `NULL|eNULL|aNULL|EXPORT|anon|RC4|DES|3DES|MD5|PSK` (unless PSK is intended), or `ALL` / `@SECLEVEL=0`.
  - `[added]` Pinned suite lists with CBC (`*_CBC_*`) or without forward secrecy (static `TLS_RSA_WITH_*`, `kRSA`). A04:2025: "drop CBC cipher suites"; ASVS 5.0 12.1.2 wants recommended suites (L2) and forward-secret suites only (L3).
  - An extra HTTP listener for an API. For browser apps, a missing redirect (HSTS belongs to the web-config module).
  - Weak mTLS:
    - `setWantClientAuth(true)` where client auth is mandatory
    - Go `tls.RequestClientCert` / `tls.RequireAnyClientCert`, which never verify the chain
    - client certificate identity not mapped to an authorized principal after the handshake
- **Language hints:**
  - Java: `SSLContext.getInstance("SSL"|"SSLv3"|"TLSv1"|"TLSv1.1")` · `setEnabledProtocols(` / `setEnabledCipherSuites(` (review the lists) · `-Dhttps.protocols=` · Spring `server.ssl.enabled-protocols`, `server.ssl.ciphers`, `server.ssl.client-auth=want|need` · `new Socket(` / `new ServerSocket(`.
  - Python: `ssl.PROTOCOL_TLSv1`, `ssl.PROTOCOL_TLSv1_1` · `ssl.wrap_socket(` (removed in 3.12) · good: `ctx.minimum_version = ssl.TLSVersion.TLSv1_2`; review `ctx.set_ciphers(`.
  - Node: `secureProtocol: 'TLSv1_method'` · `minVersion: 'TLSv1'` · `ciphers: '…'` · `tls.DEFAULT_MIN_VERSION` · `requestCert: true` without `rejectUnauthorized: true`.
  - Go: `tls.Config{MinVersion: tls.VersionTLS10}` · `CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, …}` · `ClientAuth: tls.RequestClientCert` (good: `tls.RequireAndVerifyClientCert`).
  - .NET: `SslProtocols.Ssl3`, `SslProtocols.Tls`, `SslProtocols.Tls11` · `ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls` · good: `SslProtocols.None` (OS default) or `Tls12`/`Tls13`.
  - C/OpenSSL: `SSLv3_method()`, `TLSv1_method()` · missing `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)` · `SSL_CTX_set_cipher_list(ctx, "ALL")`.
  - Server configs: nginx `ssl_protocols`/`ssl_ciphers`, Apache `SSLProtocol`/`SSLCipherSuite`, HAProxy `ssl-min-ver`.
- **Pass criteria:**
  - All sensitive channels, including internal ones, use TLS.
  - Minimum version is TLS 1.2 (1.3 preferred).
  - Suites are ECDHE + AEAD, or library defaults left untouched. Pinned lists contain no CBC or static-RSA suites `[added]`.
  - Mail and directory clients use implicit TLS or enforced STARTTLS, not opportunistic STARTTLS `[added]`.
  - Mandatory mTLS uses "need" with a verified chain and authorization of the client identity.
  - APIs have no cleartext listener.
- **Verify before reporting:**
  - Report once, by owner:
    - Deployment-level TLS (server TLS on/off, server-wide protocol versions in `server.ssl.enabled-protocols`, nginx/Apache configs) is **CFG-10**.
    - An HTTP listener without redirect, or `http://` endpoints, is **WEB-08**. HSTS is **WEB-11**.
    - CRYPTO-02 owns TLS configured in application code (`SSLContext`, `tls.Config`, `ssl.SSLContext`, client options), cipher-suite lists anywhere, mTLS, and cleartext channels that the code itself opens to other services.
  - TLS terminated by an ingress or load balancer outside the repo: mark `not_verified` and state the assumption.
  - Loopback, sidecar or service-mesh (mTLS) traffic is not a finding.
  - Dev-only profiles are not a finding.
  - Legacy versions enabled for a documented legacy peer are still a finding, rated lower.
- **Secure pattern:** keep library defaults, such as JSSE's or OpenSSL ≥ 1.1.1's. If you pin settings, use TLS 1.3 plus TLS 1.2 with `TLS_ECDHE_*_WITH_AES_*_GCM_*` / `*_CHACHA20_POLY1305_*`. Spring: `server.ssl.enabled-protocols=TLSv1.3` (Lab 9).
- **Insufficient fixes / anti-patterns:**
  - Re-enabling TLS 1.0/1.1 "for old clients" (downgrade, L06 s.14).
  - An HTTP-to-HTTPS redirect as the only protection for an API (L09).
  - TLS only at the edge with cleartext internal hops carrying credentials (L06 s.8-9).
  - A firewall or WAF as a substitute.
- **Rating hints:**
  - Cleartext credentials or card data over the Internet: likelihood high, impact high, so **High/Critical**.
  - TLS 1.0/1.1 enabled alongside 1.2: likelihood low (needs active MITM and a downgradable client), impact medium, so **Low/Medium**.
  - NULL/EXPORT/anon/RC4 suites: **Medium-High**, depending on exposure.
  - CBC or static-RSA suites offered next to AEAD suites: **Low** `[added]`. Opportunistic STARTTLS carrying credentials across the Internet: **Medium** (one stripped `STARTTLS` capability downgrades it).
- **Fix constraints (for remediation tasks):**
  - Check logs or metrics for peers still negotiating old versions before disabling them, and roll out in stages.
  - Certificates and keystores stay unchanged.
  - Regression: `openssl s_client -tls1_1` must fail, while `-tls1_2`/`-tls1_3` succeed. Add a test that the cleartext port or URL is absent or rejects requests.

### CRYPTO-03 — Cryptographically secure randomness for every security value

- **Classification:** Kingdom K3 Security Features (insecure randomness). L05 files `java.util.Random` for session IDs under K2 API Abuse. · STRIDE S, I · CWE-330, CWE-338, CWE-337 · OWASP A04:2025 (A02:2021) · typically a *bug*. Predictable seeding by design is a *flaw* (Planet Poker, L01 s.26).
- **Tier:** P1 — Math.random tokens: common, quick, exploitable
- **Course:**
  - "Using insecure pseudo random number generators (or seeding secure ones with predictable values) will result, e.g., in weak key material" (L03 s.12).
  - Planet Poker seeded with milliseconds since midnight, so the shuffle was predictable. Netscape seeded with time + PID + PPID, giving guessable SSL keys. Exploitation needs no break-in and is "virtually impossible to detect" (L01 s.26).
  - "`Random` is not intended for cryptographic applications". Use `new SecureRandom()`. Specifying `SHA1PRNG` "usually shouldn't" be done. `setSeed` only supplements the seed. `KeyGenerator` uses `SecureRandom` internally (L07 s.12-14).
  - Session-ID generator with `java.util.Random`: use `SecureRandom` (L05 s.26-27).
  - Session IDs need ≥ 128 bits of entropy; a counter + timestamp ID had about 2 bits (L04 P2 s.13-15).
- **Applies when:** code generates any of these:
  - keys, IVs/nonces, salts
  - tokens: CSRF, API keys, reset/verification links, OTPs, invitation codes
  - random passwords, capability URLs or file names
  - draws or shuffles with monetary value
- **Look for:**
  - A non-CSPRNG near security names (`token|key|secret|iv|nonce|salt|otp|code|password|session|reset`): `Random`, `Math.random`, `rand(`, `random.`, `mt_rand`, `uniqid`, `math/rand`, `System.Random`, `ThreadLocalRandom`, `numpy.random`, `lodash.random`.
  - Predictable seeds: `srand(time(`, `new Random(System.currentTimeMillis())`, `random.seed(`, `rand.Seed(time.Now().UnixNano())`, `setSeed(` with constant data.
  - Tokens built from timestamps, counters, PIDs, or a hash of predictable data, e.g. `md5(email + time())`.
  - Values shorter than 128 bits used as keys or tokens.
  - Hard-coded "random" values.
  - `SecureRandom.getInstance("SHA1PRNG")` with an explicit seed.
  - `[added]` UUIDs (`randomUUID`, `uuid4`, `Guid.NewGuid`, `gen_random_uuid()`) used as reset, invitation, API or capability tokens. ASVS 5.0 11.5.1 requires ≥ 128 bits of CSPRNG output and says "UUIDs do not respect this condition".
  - `[added]` User-space PRNG state shared across `fork()` (pre-fork servers, `multiprocessing`) without reseeding, so children emit identical values; a blocking or exhausted entropy source under heavy load (ASVS 5.0 11.5.2, L3).
- **Language hints:**
  - Java: bad `new Random(`, `Math.random()`, `ThreadLocalRandom`, commons-lang `RandomStringUtils.random*` (non-`secure()` variants) · good `new SecureRandom().nextBytes(b)`, `KeyGenerator` · `UUID.randomUUID()` is SecureRandom-backed but has only 122 random bits: fine as an identifier, not as a secret token (ASVS 5.0 11.5.1) `[added]`.
  - Python: bad `random.random/randint/choice/getrandbits/seed`, `numpy.random` · good `secrets.token_bytes(32)`, `secrets.token_urlsafe(32)`, `secrets.choice`, `os.urandom`, `random.SystemRandom()`, PyCryptodome `get_random_bytes`.
  - Node/JS: bad `Math.random()` · good `crypto.randomBytes(32)`, `crypto.randomInt`, `crypto.getRandomValues` (`crypto.randomUUID()` only for identifiers, see Verify).
  - Go: bad `math/rand`, `math/rand/v2` · good `crypto/rand` `rand.Read(b)`.
  - .NET: bad `new Random()` · good `RandomNumberGenerator.GetBytes(32)`, `RandomNumberGenerator.GetInt32(`, `RandomNumberGenerator.Fill(`.
  - C/OpenSSL/libsodium: bad `rand()`, `random()`, `drand48()`, `srand(time(NULL))`, `RAND_pseudo_bytes` · good `RAND_bytes(buf, n) == 1` (check the return), `getrandom()`, `arc4random_buf`, `randombytes_buf`.
  - PHP: bad `rand`, `mt_rand`, `uniqid`, `lcg_value`, `str_shuffle` · good `random_bytes`, `random_int`.
- **Pass criteria:** every security value comes from the platform CSPRNG (or a key generator built on it), without fixed or predictable seeding. Tokens and keys have ≥ 128 bits of entropy; a UUID is not a secret token `[added]`.
- **Verify before reporting:**
  - Trace the value to a security sink: cookie, DB token column, e-mail link, key, IV.
  - `Random` used for retry jitter, sampling, A/B buckets, load balancing, UI shuffles or test data is **not** a finding.
  - A helper named `secureRandom()` may still wrap `Math.random`, so open it.
  - Java `UUID.randomUUID()` and Python `uuid.uuid4()` are CSPRNG-backed and acceptable as **identifiers**. As a **secret token** (the value alone grants access) they fail ASVS 5.0 11.5.1 (122 bits): record `partial`, rated **Low**, and recommend 32 random bytes `[added]`. `uuid1`/UUIDv7 (time or MAC based) as a token is a `fail`.
- **Secure pattern:** `SecureRandom rnd = new SecureRandom(); byte[] t = new byte[32]; rnd.nextBytes(t);` then Base64url-encode. Generate keys with `KeyGenerator.getInstance("AES").init(256)` (L07 s.14). A shared `SecureRandom` instance is thread-safe `[added]`.
- **Insufficient fixes / anti-patterns:**
  - Hashing a predictable value (`sha256(time)`) is still predictable.
  - Seeding a CSPRNG with time.
  - Combining several `Random` outputs.
  - `SHA1PRNG` with an explicit seed.
  - Relying on the attacker not knowing the algorithm (L06 s.27).
- **Rating hints:**
  - Likelihood is medium-high: state recovery from a few `java.util.Random`/`Math.random` outputs is practical `[added]`, and Planet Poker shows it is undetectable.
  - Impact is whatever the value guards. Reset/session tokens mean account takeover; keys mean all data. Usually **High**.
- **Fix constraints (for remediation tasks):**
  - Keep token length and alphabet compatible with DB columns, validators and URL formats.
  - Invalidate tokens issued by the weak generator.
  - Replace keys generated with a weak RNG and re-encrypt the data they protect.
  - Regression: N generated tokens are unique and have the expected length and alphabet; a unit test injects or asserts the CSPRNG source.

### CRYPTO-04 — No hard-coded, embedded or leaked key material

- **Classification:** Kingdom K3 Security Features · STRIDE I, S, T · CWE-321, CWE-798, CWE-532 · OWASP A04:2025 (A02:2021) · typically a *bug*. It is a *flaw* when no key-provisioning concept exists.
- **Tier:** P1 — hard-coded keys, found quickly
- **Course:**
  - "Hiding a secret such as a cryptographic key in a code binary is virtually impossible (e.g., search for randomness)". Obscurity test: "If I were publishing the entire design and source code … would it still be secure?" (L06 s.27-28).
  - "Not a good idea to hardcode a password into a program" (keystore password, L07 s.46 notes).
  - JWT key in code: "obviously very insecure … not a very smart idea, especially as changing the key requires changing the code". Store it in a file with minimal permissions or an HSM instead (L09 s.24 notes).
  - L10 FunnyMoney T5: the log-encryption key is extracted by decompiling the app. Obfuscation (R6) only raises the effort.
  - Lab 7 `SLDecrypt` prints the secret key and IV in hex `[added observation]`.
  - Fortify "Key Management: Hardcoded Encryption Key" (`marketplace.p12` bundled in the jar) was triaged *borderline* because it was bundled by design (L04 P3 s.39).
- **Applies when:** the project uses symmetric keys, private keys, HMAC secrets, keystore passwords, salts or peppers.
- **Look for:**
  - Literals passed to crypto APIs: byte arrays, hex/Base64 strings, or `"…".getBytes()` into `SecretKeySpec`, `AESGCM(`, `createCipheriv(`, `aes.NewCipher(`, `hmac.new(`.
  - Constants named `KEY|SECRET|AES_KEY|ENCRYPTION_KEY|HMAC_KEY|MASTER_KEY|PRIVATE_KEY|PEPPER|IV`.
  - Keystore passwords in code or command lines: `KeyStore.load(…, "password".toCharArray())`, `-Djavax.net.ssl.keyStorePassword=`.
  - Private keys or keystores bundled into artifacts: `src/main/resources/**/*.p12|*.jks|*.key|*.pem`, mobile/desktop/front-end assets, `COPY *.key` in Dockerfiles.
  - Keys in client-side code (JS bundles, apps) that protect server-side data or "encrypt" requests (L10 T5).
  - Key material written to logs, stdout, exceptions or debug endpoints: `log.*(.*key`, `Helpers.asHex(key.getEncoded())`, `console.log(secret)`, key objects in `toString()`.
  - Keys serialized unencrypted, e.g. `ObjectOutputStream.writeObject(privateKey)` as in the course's HybridTest `[added]`.
- **Language hints:**
  - Java: `new SecretKeySpec("…".getBytes(), "AES")` · `new SecretKeySpec(new byte[]{…}, …)` · `static final byte[] KEY` · `KeyStore.load(in, "…".toCharArray())` · `getEncoded()` passed to a logger.
  - Python: `AESGCM(b"…")` · `Fernet(b"…")` · `key = b"…"` · Django `SECRET_KEY = "…"` in committed settings · `hmac.new(b"literal", …)`.
  - Node: `createCipheriv(alg, 'literal', iv)` · `Buffer.from('<hex>', 'hex')` constants · `createHmac('sha256', 'secret')`.
  - Go: `[]byte("…")` passed to `aes.NewCipher` / `hmac.New`.
  - .NET: `Encoding.UTF8.GetBytes("…")` assigned to `Aes.Key` or passed to `new AesGcm(` · `<machineKey validationKey="…">` in web.config.
  - C: `static const unsigned char key[] = {…}` · `EVP_EncryptInit_ex(ctx, c, NULL, (unsigned char*)"…", iv)`.
- **Pass criteria:**
  - No key material in source, bundled artifacts or client code.
  - Keys are provisioned at deploy time from KMS/HSM/OS keystore, a secret manager, or a protected file (L04 App s.10).
  - Keys are never logged or returned.
- **Verify before reporting:**
  - Keys in `src/test`, `testdata/`, examples or docs that production never loads are not findings (info at most). Check packaging excludes.
  - A literal used as a KDF salt or domain-separation label (`info=b"enc"`) is not a key.
  - Public keys and certificates are not secrets.
  - An env fallback such as `os.getenv("KEY", "dev-key")` is a finding only if the default can be active in prod (Secure by Default, L06 s.20). Defaults and placeholders in provisioning are DATA-03.
  - Report once, by owner:
    - CRYPTO-04 owns symmetric/HMAC key and IV literals in source code that crypto APIs consume, and key/IV material printed by crypto code (cross-reference DATA-11/ERR-04).
    - Committed private-key files, keystores and token-signing secrets are **DATA-02**.
    - Credentials and `.env`/CI secrets are **DATA-01/04/05**.
    - Secrets inside front-end or mobile bundles are **DATA-14**.
    - A JWT HMAC secret literal is SESS/DATA-02.
- **Secure pattern:**
  - Load at startup from a secret manager or KMS (Vault, AWS/GCP/Azure KMS) or an OS keystore (Android Keystore, L10 R14).
  - Or use a PKCS12 `KeyStore` whose password comes from the environment.
  - Or use a key file outside the repo readable only by the service user (Lab 9 `db-key`).
  - Fail closed if the key is missing.
- **Insufficient fixes / anti-patterns:**
  - Obfuscating, Base64-encoding or XOR-ing the embedded key (L06 s.27; L10 R6 only raises the effort).
  - Splitting the key across constants.
  - Moving the key into the same DB as the data.
  - "Rotate later".
- **Rating hints:**
  - Likelihood is high if the repo or binary is public or shipped to clients (decompilation, L10 T5); medium if only insiders can read it.
  - Impact covers everything the key protects: forged tokens, all records decrypted. Usually **High**; Critical for payment data or token-signing keys in public products.
- **Fix constraints (for remediation tasks):**
  - Data encrypted or signed with the old key must stay readable. Introduce a key id/version in the format, add the new key, re-encrypt (lazily or in batch), then retire the old key.
  - Treat the old key as compromised: rotate it, revoke certificates and invalidate tokens.
  - Regression: the app refuses to start without the external key; a round-trip test loads the key from a test fixture; a secret scanner (gitleaks/trufflehog) runs in CI.

### CRYPTO-05 — Encryption always provides integrity (AEAD or Encrypt-then-MAC with a keyed MAC)

- **Classification:** Kingdom K3 Security Features · STRIDE T (I via padding oracles) · CWE-353, CWE-327 · OWASP A04:2025 (A02:2021), A08:2025 (A08:2021) · a *flaw* when the format has no integrity field, a *bug* when a MAC exists but is misapplied.
- **Tier:** P2 — needs flow tracing of MAC/AEAD (ASVS L2)
- **Course:**
  - "Encryption should not be used without integrity protection (e.g., a MAC or using a cipher mode such as GCM)". The course's own AESTest and HybridTest are flagged insecure for this reason (L07 s.25, s.56, s.65).
  - Lab 7 §3 rules:
    - always combine encryption with a MAC or signature
    - use **Encrypt-then-MAC/sign** ("more secure than MAC/sign then Encrypt"), computed over **header + ciphertext**
    - with GCM, add the header as AAD (`updateAAD` before the data) and use a 128-bit tag
  - Lab 9: `AES/GCM/NoPadding` gives "encryption and integrity protection". L10 R12: messages must be "encrypted and integrity-protected" (AES-GCM).
  - Exam Q2e: an **unkeyed hash** (SHA3-256) as the "integrity" value is worthless, because the attacker recomputes it. Use HMAC with a separate key, or AEAD.
- **Applies when:** data is encrypted symmetrically (at rest, in cookies or tokens, in files or messages), or code relies on the integrity of data that passes through untrusted storage or transport.
- **Look for:**
  - Unauthenticated modes or ciphers with no MAC or signature over the result in the same flow: `CBC`, `CTR`, `CFB`, `OFB`, `RC4`, plain `ChaCha20`/`Salsa20`.
  - "Integrity" from a plain hash or CRC stored next to the data, e.g. `sha256(ciphertext)`.
  - MAC-then-encrypt, or encrypt-and-MAC over the plaintext.
  - A MAC that does not cover IV, header, algorithm id or version.
  - Ciphertexts not bound to their context (record id, user id), so they can be swapped between records `[added]`.
  - One key for both encryption and MAC (Exam Q2e).
  - A truncated AEAD tag (`GCMParameterSpec(32|64|96, …)`), or security-relevant metadata not passed as AAD.
  - Encrypting to a public key, treated as if it authenticated the sender (see CRYPTO-15).
- **Language hints:**
  - Java: bad `Cipher.getInstance("AES/CBC/PKCS5Padding"|"AES/CTR/NoPadding"|"ChaCha20")` with no `Mac.getInstance("Hmac…")` in the flow · good `"AES/GCM/NoPadding"` + `new GCMParameterSpec(128, iv)` + `updateAAD(header)`, `"ChaCha20-Poly1305"`.
  - Python: bad `Cipher(algorithms.AES(k), modes.CBC(iv))` / `modes.CTR(n)` without `hmac`/`HMAC(`, PyCryptodome `AES.MODE_CBC`/`MODE_CTR` without `HMAC.new` · good `AESGCM`, `ChaCha20Poly1305`, `Fernet`, PyCryptodome `AES.MODE_GCM` with `encrypt_and_digest` / `decrypt_and_verify`.
  - Node: bad `createCipheriv('aes-256-cbc'|'aes-256-ctr', …)` without `createHmac` · good `'aes-256-gcm'` + `getAuthTag()`/`setAuthTag()`, `'chacha20-poly1305'`.
  - Go: bad `cipher.NewCBCEncrypter`, `cipher.NewCTR`, `cipher.NewCFBEncrypter`, `cipher.NewOFB` without `hmac.New` · good `cipher.NewGCM(block)`, `chacha20poly1305.New` / `NewX`.
  - .NET: bad `Aes.Create()` (default CBC) + `CreateEncryptor()` without `HMACSHA256` · good `new AesGcm(key, 16)`, `ChaCha20Poly1305`, ASP.NET Core Data Protection.
  - C/OpenSSL: bad `EVP_aes_256_cbc()`/`EVP_aes_256_ctr()` without `HMAC(`/`EVP_MAC` · good `EVP_aes_256_gcm()`, `EVP_chacha20_poly1305()`.
  - libsodium: bad `crypto_stream_xor` alone · good `crypto_aead_xchacha20poly1305_ietf_encrypt`, `crypto_secretbox_easy`, `crypto_secretstream_xchacha20poly1305_*`.
- **Pass criteria:**
  - Every ciphertext is protected by an AEAD tag (128 bits as taught) or by an HMAC with an independent key (Encrypt-then-MAC).
  - The tag/MAC covers IV/nonce + header/metadata + ciphertext.
  - Decryption verifies it (see CRYPTO-06).
- **Verify before reporting:**
  - Integrity may come from an outer layer, e.g. the whole blob is signed or sits inside a verified signed token. Confirm the outer layer really covers this ciphertext and is verified first.
  - Disk/DB/TDE encryption is not in scope here; see CRYPTO-17.
  - Encrypt-only exports to a trusted recipient still lack integrity. Rate them lower.
- **Secure pattern:**
  - Preferred: AEAD. `AES/GCM/NoPadding` with a 128-bit tag and the header via `updateAAD`; ChaCha20-Poly1305; libsodium secretbox / XChaCha20-Poly1305; Fernet.
  - Acceptable as taught: AES-CBC/CTR + HMAC-SHA-256 over header‖IV‖ciphertext with separate keys (Lab 7 option `M`). `[added]` Today legacy only: A04:2025 says to avoid CBC and ASVS 5.0 11.3.2 names AEAD, so new formats use AEAD. Existing correct Encrypt-then-MAC is not a finding; note it as info.
- **Insufficient fixes / anti-patterns:**
  - An unkeyed hash or checksum as integrity (Exam Q2e).
  - MAC over the plaintext, then encrypt.
  - "GCM alone" in hybrid encryption when sender authenticity is needed (Lab 7).
  - Relying on padding errors to detect tampering.
- **Rating hints:**
  - Likelihood is medium when the attacker needs write access to the ciphertext (SQLi, file access). It is high when the ciphertext round-trips via the client (cookies, hidden fields, URL tokens).
  - Impact: bit-flipping changes amounts, roles or IDs, and CBC padding oracles decrypt everything `[added]`. Usually **Medium-High**.
- **Fix constraints (for remediation tasks):**
  - Existing ciphertexts have no tag. Use a versioned format: read the legacy format, re-encrypt with AEAD on access or in a migration job.
  - Fields grow by IV (12-16 B) + tag (16 B) + Base64 overhead. Lab 9 still fit `varchar(100)`.
  - Coordinate with other consumers of the format.
  - Regression: round-trip; flipping any single bit of IV, header, ciphertext or tag makes decryption fail; a legacy record is read once and rewritten in the new format.

### CRYPTO-06 — Integrity verified before decrypted data is used; failures fail closed

- **Classification:** Kingdom K5 Error Handling / K3 Security Features · STRIDE T, E · CWE-347, CWE-354, CWE-636, CWE-252 · OWASP A04:2025 (A02:2021), A08:2025 (A08:2021) · typically a *bug*.
- **Tier:** P2 — verify-before-use needs control-flow reading
- **Course:**
  - Fail Securely: a failure must not compromise security. The course lists "MAC check fails → still process data" among fail-open fallbacks (L06 s.12-14).
  - In the Lab 7 framework, `HybridDecryption.decryptDocumentStream` records `AutIntState.invalid` but **still decrypts**, and `SLDecrypt` **writes the plaintext to disk** even when the MAC or signature is wrong. The correct behaviour is to abort before decryption or output `[added observation]`.
  - `doFinal` is the step that computes and checks the GCM/CCM tag (L07 s.20). Streaming code that hands out `update()` output before `doFinal` releases unverified plaintext `[derived]`.
- **Applies when:** code decrypts data or verifies MACs/signatures on data from storage, network, files, tokens or other services.
- **Look for:**
  - Wrong order: decrypt, parse, deserialize or act *before* `verify`/`doFinal`/`final`.
  - The verification result is stored as a status, flag or log line and processing continues.
  - Plaintext is written to a file, response or DB before verification finishes.
  - Streaming AEAD where chunk output (`update`, `EVP_DecryptUpdate`, `decipher.update`) reaches the consumer before the final tag check.
  - Ignored return values: `Signature.verify()` used as a statement, `pt, _ := gcm.Open(…)`, `crypto_secretbox_open_easy(…)` result unchecked, `EVP_DecryptFinal_ex` / `EVP_DigestVerifyFinal` not checked for `== 1`.
  - Fail-open handlers: `catch (AEADBadTagException | SignatureException | GeneralSecurityException e) { log… }` followed by continued processing; `except InvalidTag: pass`; validity flags initialized to `true`.
  - Different errors or status codes for padding vs MAC vs parse failures returned to the caller, which can act as an oracle `[added]`.
- **Language hints:**
  - Java: `catch (AEADBadTagException`/`BadPaddingException`/`SignatureException` without rethrow · `signature.verify(sig);` as a statement · CBC+HMAC where `CipherInputStream` output is consumed before the `Mac` comparison.
  - Python: `except (InvalidTag, InvalidSignature): pass` · PyCryptodome `cipher.decrypt(ct)` with no `verify(tag)`; prefer `decrypt_and_verify` · `cryptography` `verify()` raises on failure, so check it is not swallowed.
  - Node: `decipher.update(ct)` used without `decipher.final()`, or before it succeeds · missing `decipher.setAuthTag(tag)` · `crypto.verify(…)` result ignored.
  - Go: `pt, _ := aead.Open(nil, nonce, ct, aad)` · `_ = rsa.VerifyPSS(…)` · `ed25519.Verify(…)` result unused.
  - .NET: `AesGcm.Decrypt` throws `AuthenticationTagMismatchException` (a `CryptographicException`), so check the catch · `rsa.VerifyData(…)` bool ignored.
  - C/OpenSSL/libsodium: unchecked `EVP_DecryptFinal_ex(ctx, out, &len)` · `if (EVP_DigestVerifyFinal(…))` (a negative error value is truthy) · `crypto_aead_*_decrypt(…)` return `!= 0` not handled.
- **Pass criteria:**
  - Verification happens first, or inside the AEAD final step.
  - Any failure aborts: no plaintext is released, no side effects occur (files, DB, outgoing calls), and a uniform error is returned.
  - Boolean results are checked, and security-state variables default to "invalid".
- **Verify before reporting:**
  - Check what the plaintext is used for. A best-effort path for non-security data (e.g. cache warmup) is lower risk.
  - Java `CipherInputStream` with GCM buffers and throws at the end. Still check that the consumer did not already write partial output.
  - High-level APIs that raise on failure (`AESGCM.decrypt`, `Fernet.decrypt`) are fine unless the exception is swallowed.
  - Report once: when the failing operation is a MAC, tag or signature verification, or decryption, record it here and cross-reference ERR-01, which owns fail-open exception paths in general. JWT verification is SESS.
- **Secure pattern:**
  - Verify the MAC in constant time over header‖IV‖ct. If invalid, throw, delete temporary output and return a generic error. Only then decrypt and parse.
  - For AEAD, use a one-shot `doFinal`/`Open`/`decrypt_and_verify` into memory and release the plaintext only after success.
  - For large data, use chunked AEAD (libsodium secretstream, Tink streaming AEAD), or write to a temp file and move it only after success `[added]`.
- **Insufficient fixes / anti-patterns:**
  - "Warn the user but still show or save the document" (Lab 7 framework).
  - Log and continue (L06 s.12 `isAdmin` pattern).
  - Verifying after parsing or deserializing, so unauthenticated data reaches the parser.
- **Rating hints:**
  - Likelihood is medium-high when attackers can supply ciphertexts or messages.
  - Impact is high when the decrypted data drives decisions (amounts, roles, files written, deserialization leading to RCE), so **High**. Medium if the data is only displayed.
- **Fix constraints (for remediation tasks):**
  - UIs that showed "integrity invalid" warnings need an explicit error path.
  - Keep client-facing messages generic and log details server-side without secrets.
  - Regression: tampered ciphertext, tag or signature gives an error, no output file and no DB write; valid input is still processed.

### CRYPTO-07 — No ECB mode (explicit or library default)

- **Classification:** Kingdom K3 Security Features · STRIDE I, T · CWE-327 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P1 — ECB grep-able, ASVS L1
- **Course:**
  - "Make sure not to use ECB mode", "ECB Mode is Evil", "never use ECB mode, but (at least) use CBC" (L07 s.25, s.59-61).
  - `Cipher.getInstance("AES")` equals `AES/ECB/PKCS5Padding`. A bare `AES`, `DES` or `Blowfish` defaults to ECB (L07 s.17). Lab 7 §2.3.2 calls ECB "(which is insecure!)".
  - The hexdump shows equal plaintext blocks producing equal ciphertext blocks (L07 s.60).
  - Exam Q2e flaw #1 is exactly this default.
  - `RSA/ECB/OAEPPadding` is **fine**: "ECB" is meaningless for RSA, which is a single block with randomized padding (L07 s.27 notes).
- **Applies when:** block ciphers are used.
- **Look for:**
  - Explicit ECB: `ECB`, `MODE_ECB`, `modes.ECB()`, `aes-128-ecb`, `CipherMode.ECB`, `EncryptEcb(`, `EVP_aes_*_ecb`, `AES_ecb_encrypt`, `DES_ecb_encrypt`, `CryptoJS.mode.ECB`.
  - Implicit ECB: Java `Cipher.getInstance("AES"|"DES"|"DESede"|"Blowfish"|"SEED"|"RC2")` with no `/mode/padding`.
  - Hand-written loops calling a raw block encrypt per 16 bytes (Go has no ECB mode, so `block.Encrypt(dst[i:], src[i:])` loops are ECB).
  - **Exclude** `RSA/ECB/*` (RSA padding is CRYPTO-11) and standard key wrap (`AESWrap`, AES-KW).
- **Language hints:** Java `Cipher\.getInstance\("(AES|DES|DESede|Blowfish|SEED|RC2)(/ECB/[^"]*)?"\)` · Python `modes.ECB()`, `AES.new(k, AES.MODE_ECB)` · Node `createCipheriv('aes-256-ecb', key, null)` · Go per-block `cipher.Block.Encrypt` loops · .NET `aes.Mode = CipherMode.ECB`, `aes.EncryptEcb(` · OpenSSL `EVP_aes_128_ecb()`, `AES_ecb_encrypt` · PHP `openssl_encrypt($d, 'aes-128-ecb', …)`, `MCRYPT_MODE_ECB`.
- **Pass criteria:** no ECB for data encryption, and every Java `Cipher.getInstance` names a full `Alg/Mode/Padding` transformation ("explicitly specify these parameters", L07 s.61; Secure by Default, L06 s.20).
- **Verify before reporting:**
  - ECB on exactly one block of uniformly random data (wrapping a random key) leaks no patterns. Recommend AES-KW/AEAD but rate Low/Info.
  - Test-only code is not a finding.
- **Secure pattern:** `Cipher.getInstance("AES/GCM/NoPadding")` with a random IV (12 B standard, 16 B as in the labs) and `GCMParameterSpec(128, iv)`. The course minimum is CBC with a random IV, plus integrity (CRYPTO-05); `[added]` for new code prefer AEAD (A04:2025, ASVS 5.0 11.3.2).
- **Insufficient fixes / anti-patterns:**
  - Switching ECB to CBC with a fixed or zero IV, which moves the bug to CRYPTO-08.
  - Switching to CBC without adding integrity.
- **Rating hints:**
  - Likelihood is medium: the attacker needs ciphertexts. Repeated blocks leak structure, and block cut-and-paste allows manipulation `[added]`.
  - Impact depends on the data. Usually **Medium**; **High** for tokens or cookies where swapping blocks changes identity or role.
- **Fix constraints (for remediation tasks):**
  - Old ECB ciphertexts must stay decryptable: add a version prefix, decrypt the old format and write the new one, and run a migration job.
  - The new format is longer (IV + tag). Check column and field sizes and interop with other consumers.
  - Regression: two encryptions of the same plaintext differ (Lab 9 test); a legacy record decrypts and is rewritten.

### CRYPTO-08 — IVs and nonces fresh, correctly sized, never reused with the same key

- **Classification:** Kingdom K3 Security Features · STRIDE I, T · CWE-329, CWE-323, CWE-1204 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P2 — static IVs grep-able; uniqueness needs reasoning
- **Course:**
  - "Never use the same IV twice as long as the key remains unchanged!" and "never use the same keystream twice!" (L07 s.20 notes).
  - **`doFinal` resets the Cipher**, so encrypting again with the same object reuses the IV and keystream (L07 s.20 notes).
  - The IV is the third `init` parameter. Generate it with `SecureRandom` and store it with the ciphertext; it is not secret (L07 s.25, s.61; Lab 7 header IV field; Lab 9 `IV || ciphertext`, "fresh IV per credit card number").
  - In DECRYPT_MODE the IV must be given. Implicit IVs exist in ENCRYPT_MODE, but "explicitly specify these parameters" (L07 s.61 notes).
  - Sizes taught: AES/SEED IV 16 B (CBC/CTR/GCM); 3DES 8 B; ChaCha20 nonce 12 B with counter 1; GCM tag 128 bits (Lab 7 §3).
  - L10 R13: a fresh random 128-bit value per message.
  - `[added]` Facts beyond the course:
    - GCM's standard nonce is 12 B.
    - Reusing a GCM nonce under one key leaks the XOR of the plaintexts and the authentication key, which enables forgeries.
    - With random 96-bit nonces, keep to ≤ 2^32 messages per key.
    - CBC IVs must be unpredictable, not merely unique.
- **Applies when:** any mode or cipher with an IV or nonce is used (CBC, CTR, GCM, CCM, ChaCha20(-Poly1305), XChaCha20, secretbox).
- **Look for:**
  - Constant or zero IVs:
    - `new byte[16]` never filled by `nextBytes`
    - `b"\x00"*16`, `Buffer.alloc(16)`
    - `iv = "1234567890123456"`, `static final byte[] IV`
    - an IV read from config
  - IVs derived from the key, password, record id or timestamp. Counters that restart (process restart, per-instance counters in multi-instance deployments) `[added]`.
  - One IV generated in a constructor, static block or singleton and used for many messages.
  - A `Cipher` stored as a field and reused after `doFinal` without re-`init` (L07 s.20).
  - A storage format with no IV field (a hint that the IV is fixed).
  - Wrong sizes:
    - GCM nonce under 12 B, or a CBC IV that is not the block size
    - ChaCha20 nonce ≠ 12 B (XChaCha20: 24 B)
    - GCM tag under 128 bits
  - Random nonces with an 8-byte-nonce cipher (original `crypto_aead_chacha20poly1305_encrypt`), or very high volumes under one GCM key.
- **Language hints:**
  - Java: `new IvParameterSpec(new byte[16])` · `new IvParameterSpec("…".getBytes())` · `new GCMParameterSpec(128, FIXED_IV)` · `new ChaCha20ParameterSpec(constNonce, 1)` · a `Cipher` field `init`ed once.
  - Python: `modes.CBC(b"\0"*16)` · `AESGCM(k).encrypt(b"\0"*12, …)` · module-level `NONCE = …` · good `os.urandom(12)`.
  - Node: `createCipheriv(alg, key, Buffer.alloc(16))` · module-level `const IV` · good `crypto.randomBytes(12)`.
  - Go: `nonce := make([]byte, gcm.NonceSize())` without `io.ReadFull(rand.Reader, nonce)`.
  - .NET: `aes.IV = new byte[16]` / a literal · one `Aes` instance (random IV per *instance*) reused for many `CreateEncryptor()` calls `[added]` · `AesGcm` nonce constant.
  - C/libsodium: `unsigned char iv[16] = {0}` · `EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL)` for CBC/GCM · `crypto_secretbox_easy(c, m, n, CONST_NONCE, k)` · good `randombytes_buf(nonce, sizeof nonce)`.
- **Pass criteria:**
  - Each encryption gets a new IV/nonce from a CSPRNG (or a provably unique, never-restarting counter), of the correct size, stored with the ciphertext.
  - Tags are 128 bits.
  - No Cipher object is reused without re-init.
- **Verify before reporting:**
  - A static IV with a key used **once** is acceptable, e.g. a fresh random session key per message in hybrid encryption. Confirm the key really is single-use.
  - Deliberate deterministic encryption (searchable fields) must use AES-SIV / AES-GCM-SIV with its own key; plain CBC/GCM with a fixed IV is still a finding `[added]`.
  - 16-B GCM IVs (as in Lab 7/9) work and are not a vulnerability; note 12 B as the standard.
- **Secure pattern:** `byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv); c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv)); out = iv ‖ c.doFinal(pt);` (Lab 9 structure). For large volumes, use XChaCha20-Poly1305 with 24-B random nonces `[added]`.
- **Insufficient fixes / anti-patterns:**
  - Keeping a fixed IV "secret" (the IV is public; uniqueness matters).
  - Deriving the IV from a hash of the plaintext.
  - In-memory counters that reset on restart.
- **Rating hints:**
  - GCM/CTR/ChaCha20 nonce reuse: likelihood medium-high (two ciphertexts suffice), impact high (plaintext recovery, GCM forgeries), so **High**.
  - A fixed CBC IV: likelihood medium, impact medium (equal prefixes leak, chosen-plaintext attacks), so **Medium**.
- **Fix constraints (for remediation tasks):**
  - Old ciphertexts need their IV to decrypt. Keep the fixed IV as a legacy constant for the old format version, and write new data with random IVs.
  - After GCM nonce reuse, rotate the key.
  - Regression: two encryptions of the same plaintext give different IVs and ciphertexts; N encryptions yield N unique IVs; repeated use of the same service or Cipher object keeps working.

### CRYPTO-09 — No broken or deprecated ciphers (DES, 3DES, RC4, Blowfish, RC2)

- **Classification:** Kingdom K3 Security Features (weak encryption) · STRIDE I · CWE-327, CWE-326 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P1 — broken ciphers grep-able, ASVS L1
- **Course:**
  - "Even communication protocols that are considered secure often support older algorithms due to backward compatibility (e.g., DES / RC4 / MD5 in TLS)" (L03 s.12).
  - RC4 is "no longer considered to be secure" (Lab 7 §3). `RC4-128` without integrity is the lab's deliberately insecure combination.
  - Libraries keep old algorithms only "for backward compatibility" (L07 s.11). AES (128/192/256), SEED (via Bouncy Castle) and CHACHA20 are the ciphers the course uses.
  - `[added]` DES has a 56-bit, brute-forceable key. 3DES/DESede and Blowfish have 64-bit blocks (Sweet32), and NIST no longer allows 3DES for encryption. RC2, IDEA and CAST5 are legacy.
- **Applies when:** symmetric ciphers are selected anywhere (code, config, protocol negotiation).
- **Look for:** `\b(DES|DESede|3DES|TripleDES|TDEA|RC4|ARCFOUR|ARC4|RC2|Blowfish|IDEA|CAST5|Skipjack)\b` and `des-ede3`, `des-cbc`, `bf-cbc`, `rc4`, `rc2-cbc` in cipher selection or config.
- **Language hints:** Java `Cipher.getInstance("DES…"|"DESede…"|"RC4"|"ARCFOUR"|"Blowfish…"|"RC2…")`, `KeyGenerator.getInstance("DESede")` · Python `algorithms.TripleDES`, `algorithms.ARC4`, `algorithms.Blowfish` (now under `cryptography.hazmat.decrepit`), PyCryptodome `DES.new`, `DES3.new`, `ARC4.new`, `Blowfish.new`, `ARC2.new` · Node `'des-ede3-cbc'`, `'des-cbc'`, `'rc4'`, `'bf-cbc'` · Go `des.NewCipher`, `des.NewTripleDESCipher`, `rc4.NewCipher`, `golang.org/x/crypto/blowfish` · .NET `DES.Create()`, `TripleDES.Create()`, `RC2.Create()`, `*CryptoServiceProvider` · OpenSSL `EVP_des_*`, `EVP_des_ede3_*`, `EVP_rc4()`, `EVP_bf_*`, `RC4(`, `DES_*`.
- **Pass criteria:** new encryption uses only AES-128/192/256 or ChaCha20(-Poly1305)/XChaCha20, or a mandated national cipher (SEED) from a vetted provider.
- **Verify before reporting:**
  - Decrypt-only use to read legacy data, or interop with a fixed external standard (legacy HSM, payment protocols), is `partial`; note whether a migration plan exists.
  - Blowfish inside **bcrypt** is a password hash, not a cipher. That belongs to AUTHN and is not a finding here.
- **Secure pattern:** AES-GCM or ChaCha20-Poly1305 (CRYPTO-05).
- **Insufficient fixes / anti-patterns:**
  - "Three-key 3DES is 168 bits, so it's fine" (the 64-bit block remains).
  - RC4 with the first bytes dropped.
  - Swapping the cipher but keeping ECB or no MAC.
- **Rating hints:**
  - DES or RC4: practical attacks exist, so **Medium-High** depending on the data.
  - 3DES or Blowfish: likelihood low (about 32 GB under one key), so **Low-Medium**.
- **Fix constraints (for remediation tasks):**
  - Keep a legacy read path via a versioned format.
  - External partners may still require 3DES. Isolate that in an adapter and record a risk-acceptance decision (an `accept` treatment needs an owner).
  - Regression: a legacy fixture still decrypts; new writes carry the AES-GCM version marker.

### CRYPTO-10 — No MD5 or SHA-1 for security purposes

- **Classification:** Kingdom K3 Security Features · STRIDE T, S · CWE-328, CWE-327 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P1 — MD5/SHA-1 grep-able, ASVS L1
- **Course:**
  - "MD5 and SHA1 are NOT secure!" Java keeps them only for backward compatibility (L07 s.10-11).
  - Recommended: `SHA-256`, `SHA-512`, `SHA3-256`, `SHA3-512` (`MessageDigest.getInstance("SHA3-256")`).
  - Signatures: `SHA256withRSA`, `SHA512withRSA`, `SHA3-*withRSA`. `SHA1withRSA` is insecure `[derived]`.
  - K3 names MD5 among the weak legacy algorithms in TLS (L03 s.12).
  - `HmacSHA1`/`HmacMD5` appear without a verdict. `[added]` HMAC-SHA1 is not broken but is legacy; HMAC-MD5 is deprecated.
- **Applies when:** hashes are used for any of these:
  - integrity or signatures
  - certificate fingerprints or pinning
  - content addressing that guards a security decision (cross-tenant dedup, cache keys an attacker can influence)
  - commitments, key derivation, token generation
- **Look for:** `md5|sha-?1` in `MessageDigest.getInstance`, `hashlib.md5/sha1`, `createHash('md5'|'sha1')`, `MD5.Create`, `SHA1.Create`, `md5(`, `sha1(`, `DigestUtils.md5Hex/sha1Hex`, `SHA1withRSA`, `SHA1withECDSA`, `HmacMD5`, `HmacSHA1`, `EVP_md5()`, `EVP_sha1()`, `crypto/md5`, `crypto/sha1`; certificate or CSR generation signed with SHA-1.
- **Language hints:** Java `MessageDigest.getInstance("MD5"|"SHA1"|"SHA-1")`, `Signature.getInstance("SHA1withRSA")`, `Mac.getInstance("HmacMD5")` · Python `hashlib.md5(`, `hashlib.sha1(`, `hashes.MD5()`, `hashes.SHA1()` · Node `createHash('md5'|'sha1')`, `createSign('RSA-SHA1')` · Go `md5.Sum`, `sha1.Sum` · .NET `MD5.Create()`, `SHA1.Create()`, `SHA1Managed`, `MD5CryptoServiceProvider`, `HashAlgorithmName.SHA1` in signing · OpenSSL `EVP_md5()`, `EVP_sha1()`, `MD5(`, `SHA1(`.
- **Pass criteria:** security-relevant hashing uses SHA-2 (≥ 256) or SHA-3 (or BLAKE2/BLAKE3 `[added]`); signatures use SHA-256 or stronger; HMAC uses SHA-256 or stronger. HMAC-SHA1 for legacy interop is `partial`/info.
- **Verify before reporting:**
  - **Non-security uses are not findings** (info at most): ETags, cache keys within one trust domain, checksums against accidental corruption, Git object IDs, sharding, Gravatar URLs.
  - Python `hashlib.md5(usedforsecurity=False)` explicitly marks a non-security use.
  - HMAC-SHA1 in TOTP (RFC 6238 default) is acceptable `[added]`.
  - MGF1-SHA1 inside OAEP is not a collision use.
  - Password hashing with MD5/SHA-1 belongs to AUTHN.
  - An unkeyed hash used as "integrity" is primarily CRYPTO-05.
- **Secure pattern:** `MessageDigest.getInstance("SHA-256")` or `"SHA3-256"` · `Signature.getInstance("SHA256withRSA")` · `Mac.getInstance("HmacSHA256")`.
- **Insufficient fixes / anti-patterns:**
  - Salting or double-hashing MD5 for integrity.
  - Truncating SHA-256 to 64 bits for security identifiers `[added]`.
  - `[added]` Truncated digests or tags below 256-bit output where collision resistance is needed (content-addressed integrity, dedup across tenants, signature pre-hashes; ASVS 5.0 11.4.3).
- **Rating hints:**
  - Signatures or collision-sensitive checks over attacker-influenced data: **Medium-High**. MD5 chosen-prefix collisions are practical; SHA-1 collisions are practical but costly `[added]`.
  - Other uses: usually **Low-Medium**.
  - `[added]` NIST IR 8547 removes SHA-1 from FIPS-validated modules after 2030. Legacy verify-only use is still `partial` today, with a migration note.
- **Fix constraints (for remediation tasks):**
  - Stored digests and signatures must stay verifiable. Store the algorithm id with each digest, verify old ones, and write new ones with SHA-256.
  - All verifiers must support the new algorithm (interop), and certificates may need re-issuing.
  - Regression: known-answer tests for the new hash; a legacy fixture still verifies during the migration window.

### CRYPTO-11 — RSA encryption uses OAEP; bulk data uses hybrid encryption

- **Classification:** Kingdom K3 Security Features · STRIDE I · CWE-780, CWE-327 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P1 — PKCS#1 v1.5 encryption grep-able, ASVS L1
- **Course:**
  - `RSA/ECB/OAEPPadding` (PKCS #1 v2): "It's recommended to use OAEPPadding for security reasons". `RSA/ECB/PKCS1Padding` (v1.5) and a bare `"RSA"` (which defaults to it) are not recommended (L07 s.27, s.29 notes). Lab 7 §2.3.8: OAEP "guarantees usage of a secure RSA padding scheme".
  - For **signatures**, PKCS#1 v1.5 "is fine" (L07 s.29).
  - One RSA operation handles at most the modulus size (2048 bits gives 256 B).
  - Large data uses **hybrid encryption**: a random AES session key, the data encrypted symmetrically with integrity, and the key wrapped with RSA-OAEP via `Cipher.WRAP_MODE` / `unwrap(…, "AES", Cipher.SECRET_KEY)` (L07 s.62-68; Lab 7).
  - `[added]` PKCS#1 v1.5 encryption is open to Bleichenbacher/Marvin padding-oracle attacks. `NoPadding` is textbook RSA: deterministic and malleable.
- **Applies when:** RSA encryption or key transport is used.
- **Look for:**
  - Weak transformations: bare `"RSA"`, `RSA/ECB/PKCS1Padding`, `RSA/ECB/NoPadding`, `RSA/NONE/NoPadding`.
  - v1.5 in encryption APIs: `PKCS1v15()` passed to `encrypt`/`decrypt`, `RSA_PKCS1_PADDING`, `EncryptPKCS1v15`, `RSAEncryptionPadding.Pkcs1`, `RSACryptoServiceProvider.Encrypt(m, false)`, `openssl_public_encrypt` without a padding argument.
  - RSA applied in a loop over data chunks or to whole files.
  - The same RSA key used for signing and encryption `[added]`.
- **Language hints:**
  - Java: bad `Cipher.getInstance("RSA")` / `"RSA/ECB/PKCS1Padding"` · good `"RSA/ECB/OAEPPadding"` or `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`. For interop, pass `new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)`, because SunJCE keeps MGF1-SHA1 otherwise `[added]`.
  - Python: bad `key.encrypt(m, padding.PKCS1v15())`, PyCryptodome `Crypto.Cipher.PKCS1_v1_5.new(key)` · good `padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)`, `PKCS1_OAEP.new(key, hashAlgo=SHA256)`.
  - Node: bad `publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, m)`; `--security-revert=CVE-2023-46809` re-enables v1.5 `privateDecrypt` `[added]` · good `padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'`.
  - Go: bad `rsa.EncryptPKCS1v15`, `rsa.DecryptPKCS1v15` · good `rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)`.
  - .NET: bad `RSAEncryptionPadding.Pkcs1`, `RSACryptoServiceProvider.Encrypt(m, false)` · good `rsa.Encrypt(m, RSAEncryptionPadding.OaepSHA256)`.
  - C/OpenSSL: bad `RSA_public_encrypt(…, RSA_PKCS1_PADDING|RSA_NO_PADDING)`, `EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING)` · good `RSA_PKCS1_OAEP_PADDING`.
  - PHP: bad `openssl_public_encrypt($d, $c, $k)` (default PKCS1) · good `OPENSSL_PKCS1_OAEP_PADDING`.
  - libsodium: use `crypto_box_seal` instead of RSA.
- **Pass criteria:**
  - All RSA encryption and key wrapping uses OAEP.
  - Data larger than a key is encrypted hybridly: AEAD plus RSA-OAEP, ECIES or `crypto_box_seal`.
  - Signatures may use PKCS#1 v1.5 or PSS.
- **Verify before reporting:**
  - `PKCS1v15` in **sign/verify** code (`SHA256withRSA`) is not a finding.
  - Weigh the decryption side: an online endpoint that decrypts attacker input and returns distinguishable errors is the dangerous case.
  - A peer that only supports v1.5 (legacy smart card) makes this `partial`.
- **Secure pattern:** `Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding"); c.init(Cipher.WRAP_MODE, certificateOrPublicKey); byte[] wrapped = c.wrap(aesKey);` (L07 s.63; Lab 7 `encryptSecretKey`).
- **Insufficient fixes / anti-patterns:**
  - Encrypting large data block by block with RSA.
  - Removing "ECB" from the RSA transformation string (meaningless).
  - Using one key pair for both signing and encryption.
- **Rating hints:**
  - v1.5 with an online decryption oracle: likelihood medium, impact high (session keys recoverable), so **High**.
  - Offline use without an oracle: **Low-Medium**.
  - `NoPadding`: **High**.
- **Fix constraints (for remediation tasks):**
  - Keys wrapped with v1.5 must be unwrapped once and re-wrapped with OAEP.
  - Peers must support OAEP with **matching** OAEP/MGF1 hash parameters; Java's default SHA-1 vs SHA-256 elsewhere is a common interop break.
  - Regression: OAEP round-trip; a cross-library interop test with explicit parameters; v1.5 input is rejected after migration.

### CRYPTO-12 — Adequate key lengths and algorithm parameters

- **Classification:** Kingdom K3 Security Features · STRIDE I, S · CWE-326 · OWASP A04:2025 (A02:2021) · a *bug*; a *flaw* if users or config can choose weak options.
- **Tier:** P2 — key sizes ASVS L2 (128-bit security)
- **Course:**
  - "Using short key lengths" is the first K3 example (L07 s.7).
  - AES keys are 128/192/256; `KeyGenerator` accepts only these (L07 s.14-15). RSA 2048 is the default and is used in the examples, 4096 in the elaborate example (L07 s.26, keytool `-keysize`).
  - "Offer only secure options": macOS requires RSA ≥ 2048 (good); GPG allows RSA 1024 without warning (bad) (L06 s.24).
  - GCM tag 128 bits; ChaCha20 key 256 bits (Lab 7).
  - Per the course, keytool defaults to DSA, so use `-keyalg rsa` explicitly.
  - `[added]` Use EC P-256 / X25519 / Ed25519 or stronger. DH and DSA need ≥ 2048 bits. HMAC keys need ≥ 256 random bits (a weak JWT HMAC secret belongs to SESS; Lab 8 Ch7). The RSA public exponent should be 65537.
- **Applies when:** keys are generated or configured, or users can choose key or algorithm parameters.
- **Look for:**
  - `(512|768|1024)` near `RSA|DSA|DH|keysize|key_size|modulus|bits|initialize|modulusLength`; `-keysize 1024`; `openssl genrsa … 1024`; `dhparam 1024`.
  - AES keys of 40/56/64 bits, or keys truncated to 8 bytes.
  - Weak curves: `secp160|secp192|P-192|prime192v1|sect163|P-224` (legacy).
  - HMAC secrets shorter than 32 bytes, and GCM tags under 128 bits.
  - UI or config choices that allow weak sizes or algorithms.
  - `[added]` Key exchange that accepts peer-chosen or custom DH groups (`DHParameterSpec` from the peer, `dhparam` files under 2048 bits) or skips peer public-key validation for ECDH (no on-curve check in hand-rolled code: invalid-curve attack; ASVS 5.0 11.6.2).
- **Language hints:** Java `KeyPairGenerator.initialize(1024)`, `keyGen.init(56|64)`, `new ECGenParameterSpec("secp192r1")` · Python `rsa.generate_private_key(public_exponent=65537, key_size=1024)`, `RSA.generate(1024)`, `ec.SECP192R1()` · Node `generateKeyPairSync('rsa', { modulusLength: 1024 })`, `createDiffieHellman(1024)` · Go `rsa.GenerateKey(rand.Reader, 1024)`, `elliptic.P224()` · .NET `RSA.Create(1024)`, `new RSACryptoServiceProvider(1024)`, `new DSACryptoServiceProvider(1024)` · OpenSSL `EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024)`, `RSA_generate_key_ex(r, 1024, …)` · libsodium has fixed sizes (`na`).
- **Pass criteria:** AES ≥ 128 (256 for long-term data); RSA ≥ 2048 (course default); EC ≥ 256-bit curves; DH ≥ 2048; random HMAC keys ≥ 256 bits; GCM tag 128. No option exists to pick weaker values. Peer keys and DH groups are validated or fixed `[added]`.
  - `[added]` ASVS 5.0 11.2.3 (L2) asks for 128-bit security, i.e. RSA/DH ≥ 3072. Course content wins: RSA-2048 passes, with a hardening note for new keys.
  - `[added]` NIST IR 8547 (final 2026-10-27): RSA, ECDSA, EdDSA, DH, ECDH and MQV of **every size** are deprecated after 2030 and disallowed after 2035 ("legacy use" afterwards: decrypt or verify only); 112-bit symmetric security is disallowed from 2030. This replaces the older advice "RSA-3072 for protection beyond 2030". Treat it as migration guidance under CRYPTO-22, **not** as a failing finding for today's classical keys.
- **Verify before reporting:**
  - Small keys in unit tests (for speed) are fine.
  - Keys from an external PKI: check the certificates or config committed to the repo, otherwise `not_verified`.
  - Verifying old signatures made with weak keys is `partial` if new signatures are strong.
  - AES-128 vs AES-256 is **not** a finding.
  - Classical RSA/ECC keys of adequate size are **not** a finding because of the post-quantum deadlines; record PQ readiness under CRYPTO-22 `[added]`.
- **Secure pattern:** `KeyGenerator.getInstance("AES").init(256)`; `KeyPairGenerator.getInstance("RSA").initialize(3072)`; or `KeyPairGenerator.getInstance("EC")` with `secp256r1`, or Ed25519.
- **Insufficient fixes / anti-patterns:**
  - Letting users pick 1024 "for compatibility" (L06 s.24).
  - "1024 is fine for short-lived keys".
- **Rating hints:**
  - RSA-1024: likelihood low-medium (needs well-funded attackers `[added]`), impact high, so **Medium**.
  - RSA-512 or DES-56: **High**.
- **Fix constraints (for remediation tasks):**
  - New keys and certificates must reach all peers: plan a rollover window that accepts both keys for verification.
  - Re-encrypt or re-sign data under the weak key.
  - Check field sizes for signatures and ciphertexts (2048 bits gives 256 B; 4096 gives 512 B) and update pinning configs.
  - Regression: a test asserts the generated key size; peers accept the new key.

### CRYPTO-13 — Keys derived properly; no password or string used directly as a key; one key per purpose

- **Classification:** Kingdom K3 Security Features · STRIDE I, S · CWE-916, CWE-326, CWE-760 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P2 — KDF correctness needs parameter review
- **Course:**
  - A key built from `"InputDataForKey!"` "is much weaker than the one that is randomly generated and … could easily be broken with a dictionary-based attack". Key data based on passwords or user input must be "long and random enough" (L07 s.16).
  - Lab 7 uses the raw password bytes as the HMAC key (`new SecretKeySpec(password, macAlgorithm)`). `[added]` Use a KDF instead.
  - Exam Q2e flaw #3: taking the first 32 bytes of a key and **zero-padding short keys** gives weak keys. Using **one key for encryption and MAC** is also wrong. Derive keys properly (PBKDF2/HKDF) and separate them.
  - Lab 8 Ch3 decrypts with `openssl enc … -pbkdf2`, a KDF applied to a password.
  - Login password storage belongs to AUTHN.
- **Applies when:** a key is derived from a password, passphrase, shared string or another key, or one key serves several purposes.
- **Look for:**
  - A password or string used directly as a key:
    - `.getBytes()` / `.encode()` of a password passed to `SecretKeySpec`, `AESGCM`, `createCipheriv`, `hmac.new`
    - `Arrays.copyOf(pw, 16|32)`
    - `key.ljust(32, b"\0")`, `padEnd(32, "0")`, `substring(0, 16)`
    - a single `sha256(password)` used as the AES key
  - Weak KDFs:
    - `EVP_BytesToKey`
    - Node `crypto.createCipher(alg, password)` (MD5-based, no salt, no iterations)
    - `PasswordDeriveBytes` (PBKDF1)
    - `new Rfc2898DeriveBytes(pw, salt)` (defaults to 1000 iterations of SHA-1)
    - PBKDF2 with fewer than 100k iterations
    - `CryptoJS.AES.encrypt(msg, "passphrase")`
    - `openssl enc` without `-pbkdf2`/`-iter`
  - A missing, constant or short salt. Use ≥ 128 bits; the course's floor for password salts is 64 bits (L04 App s.8).
  - Key reuse across purposes: one key for encryption and MAC, for all tenants or data classes, or for both JWT signing and data encryption. A master key used directly instead of deriving subkeys.
  - "Keys" in config that are really passwords (`ENCRYPTION_KEY=changeme`).
- **Language hints:**
  - Java: bad `new SecretKeySpec(password.getBytes(), "AES")` · good `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec(pw, salt, 600_000, 256))` then `new SecretKeySpec(k.getEncoded(), "AES")` · HKDF via Bouncy Castle `HKDFBytesGenerator` or the JDK 25 `KDF.getInstance("HKDF-SHA256")` `[added]`.
  - Python: good `PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)`, `Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)`, `HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"enc")`, `hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)`, argon2-cffi `hash_secret_raw(…, type=Type.ID)`.
  - Node: bad `crypto.createCipher(` · good `crypto.scryptSync(pw, salt, 32, { N: 2**17, maxmem: 256 * 1024 * 1024 })`, `crypto.pbkdf2Sync(pw, salt, 600000, 32, "sha256")`, `crypto.hkdfSync("sha256", ikm, salt, info, 32)`.
  - Go: good `argon2.IDKey(pw, salt, 1, 64*1024, 4, 32)`, `scrypt.Key(…)`, `pbkdf2.Key(…, sha256.New)` (`golang.org/x/crypto` or stdlib `crypto/pbkdf2`, `crypto/hkdf` in Go ≥ 1.24), `hkdf.New(sha256.New, secret, salt, info)`.
  - .NET: bad `PasswordDeriveBytes`, `new Rfc2898DeriveBytes(pw, salt)` · good `Rfc2898DeriveBytes.Pbkdf2(pw, salt, 600_000, HashAlgorithmName.SHA256, 32)`, `HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, info)`.
  - C/OpenSSL: bad `EVP_BytesToKey` · good `PKCS5_PBKDF2_HMAC(pw, n, salt, sn, 600000, EVP_sha256(), 32, key)`, `EVP_KDF_fetch(NULL, "HKDF", NULL)`, `"ARGON2ID"` (OpenSSL ≥ 3.2).
  - libsodium: good `crypto_pwhash(key, 32, pw, n, salt, crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_ARGON2ID13)`, `crypto_kdf_derive_from_key(sub, 32, id, "CTX_ENC_", master)`.
- **Pass criteria:**
  - Keys are random wherever possible.
  - Password-based keys use Argon2id, scrypt or PBKDF2 with a random per-item salt (≥ 128 bits) and current work factors, e.g. PBKDF2-HMAC-SHA256 ≥ 600 000 iterations (OWASP 2023) `[added]`.
  - Subkeys per purpose come from HKDF or `crypto_kdf` with distinct `info`/context.
  - Key material is never truncated or padded.
- **Verify before reporting:**
  - If the "password" is really a high-entropy random secret (≥ 256 random bits from a secret store), HKDF or direct use as an HMAC key is acceptable and a slow KDF is unnecessary.
  - Check whether KDF parameters are stored with the ciphertext so they can be raised later.
  - Test code is not a finding.
- **Secure pattern:** see the hints. Store `{kdf, salt, iterations/params}` in the ciphertext header, and derive separate `k_enc` and `k_mac` via HKDF (`info="enc"` / `"mac"`).
- **Insufficient fixes / anti-patterns:**
  - "Adding a salt but keeping a fast hash" (Lab 8 Ch3 insufficient fix).
  - Zero-padding short keys (Exam Q2e).
  - One SHA-256 over the password treated as a "KDF".
  - Reusing one key "because both are AES-256".
- **Rating hints:**
  - Likelihood medium-high: once ciphertexts or MACs are obtained, the dictionary attack runs offline and no rate limiting is possible.
  - Impact is the protected data. Usually **High**; **Medium** if the input is enforced to be long and random.
- **Fix constraints (for remediation tasks):**
  - Data under the old derived key must be re-encrypted. Password-derived keys can only be re-derived when the user next supplies the password, so re-encrypt on next unlock.
  - Version the KDF parameters for later upgrades.
  - Regression: a known-answer test with stored params; different salts yield different keys; the encryption and MAC keys differ.

### CRYPTO-14 — Receiver enforces algorithm and integrity policy (no downgrade via untrusted metadata)

- **Classification:** Kingdom K1 Input Validation (untrusted metadata) / K3 Security Features · STRIDE T, I · CWE-757, CWE-347 · OWASP A04:2025 (A02:2021) · typically a *flaw* (the message, not the receiver, decides).
- **Tier:** P2 — metadata downgrade needs protocol understanding
- **Course:**
  - Version-downgrade attacks (NTLM→LM, TLS 1.2→SSL 3.0 POODLE, 4G→GSM) violate Fail Securely (L06 s.14).
  - L06 code-review question: is there "any negotiation that an attacker can influence, such as an algorithm or 'integrity: none' chosen from an untrusted header?" Container headers are untrusted input (L06 s.29).
  - In Lab 7 the auth/integrity type (`M`/`S`/`N`) and the cipher name come from the **unauthenticated** header. An attacker can strip the MAC and set `N`, or choose `RC4`, and the receiver accepts `[added lab analysis]`.
  - The `N` option is "supported but not a smart choice" (Lab 7).
  - The JWT `alg` header is a SESS concern (Lab 8 Ch6 `alg:None`).
- **Applies when:** ciphertexts, signed messages, tokens or files carry algorithm identifiers, version fields, integrity-mode flags or key ids, or a protocol negotiates algorithms.
- **Look for:**
  - Algorithm names taken from the data: `Cipher.getInstance(header.getAlgorithm())`, `Mac.getInstance(msg.alg)`, `Signature.getInstance(fromInput)`, `hashlib.new(req.args["alg"])`, `createDecipheriv(meta.alg, …)`, `EVP_get_cipherbyname(hdr->alg)`.
  - Branches that skip verification: `if (type == NONE)`, an absent MAC field that is still accepted, a version byte that selects a legacy unauthenticated format.
  - A `kid` that selects keys from an unbounded store or file path.
  - `catch (NoSuchAlgorithmException e)` falling back to a weaker algorithm (L07 s.11; Fail Securely).
- **Language hints:** Java `getInstance\(\w+\.get(Alg|Algorithm|Cipher|Type)\w*\(\)\)` · Python `getattr(algorithms, name)`, `hashlib.new(name)` · Node `createDecipheriv(header.alg`, `createVerify(header.alg` · Go `switch hdr.Alg` with a `"none"`/default case that skips verification · .NET `CryptoConfig.CreateFromName(input)`, `SymmetricAlgorithm.Create(name)` · C `EVP_get_cipherbyname(` / `EVP_get_digestbyname(` on parsed input.
- **Pass criteria:**
  - The receiver has a fixed policy, independent of the message: expected algorithms, mandatory integrity, minimum version.
  - Header values only select among allow-listed strong options.
  - The header is authenticated (GCM AAD, or inside the MAC/signature; Lab 7 §3.3).
  - Missing or unknown values are rejected.
- **Verify before reporting:**
  - An allow-list of strong algorithms chosen by header is fine; that is crypto agility.
  - Check whether the weak branch is reachable for inbound data from untrusted parties, or only for local/legacy files.
- **Secure pattern:** `if (!ALLOWED_ALGS.contains(h.alg) || h.integrity != Integrity.REQUIRED || h.version < MIN_VERSION) throw new SecurityException();` then verify the MAC over header‖ct before decrypting.
- **Insufficient fixes / anti-patterns:**
  - "Be liberal in what you accept" for crypto formats.
  - Keeping a `none` mode "for debugging".
  - Rejecting only known-bad names (a deny-list, L06 s.29).
- **Rating hints:** likelihood medium-high, because an attacker who can modify messages simply edits the header. Impact is an integrity bypass or forgery, so usually **High**.
- **Fix constraints (for remediation tasks):**
  - Legacy algorithms may stay for decrypting stored data created before a cut-over date, or until it is re-encrypted. Never accept them for fresh inbound messages.
  - Update interop partners together.
  - Regression: a header changed to `N`/RC4/`none`/an unknown value is rejected; a valid message is accepted.

### CRYPTO-15 — Signatures and MACs verified against trusted keys; sender authenticity and freshness

- **Classification:** Kingdom K3 Security Features · STRIDE S, T, R · CWE-347, CWE-295, CWE-294 · OWASP A04:2025 (A02:2021), A08:2025 (A08:2021) · typically a *flaw*.
- **Tier:** P2 — trust anchors and freshness need design view
- **Course:**
  - In Lab 7 the verification certificate is taken **from the message header** with no chain or trust check, so an attacker re-signs with their own key `[added observation]`.
  - Lab 7 final remarks: self-signed certificates must be replaced by CA-issued ones, so the sender encrypts to the real recipient and the recipient learns the true sender.
  - **GCM alone does not authenticate the sender** in hybrid encryption. The RSA-encrypted session key is unauthenticated, so anyone can create a valid message; add a MAC or signature (Lab 7 §3).
  - **Replay protection** is missing in Lab 7: "including a timestamp in the file header could be one way".
  - L10 R13: a per-message random 128-bit value binds each response to its request.
  - Exam Q5: integrity-protect messages and add nonces or sequence numbers against replay.
- **Applies when:** the system verifies signatures or MACs on messages, files, webhooks, licenses, updates or inter-service calls, or implements its own secure-message format.
- **Look for:**
  - Keys taken from the message:
    - `CertificateFactory.getInstance("X.509").generateCertificate(<bytes from the message>)` passed to `initVerify` with no `CertPathValidator`, truststore or pinned-key comparison
    - `x509.load_pem_x509_certificate(msg.cert)`, or a public key or JWK carried in the payload (JWT `jwk`/`x5c`/`jku` belong to SESS)
  - Self-signed sender certificates accepted without pinning or an allow-list; `kid` lookups that fall back to "any key".
  - Encryption to the recipient's public key (`crypto_box_seal`, RSA-wrapped key + GCM) treated as proof of the sender.
  - Webhook HMAC checks that are missing, run only when the signature header is present, or use one secret for all tenants `[added]`.
  - Messages with no timestamp, nonce or sequence number; values that are never checked; values outside the signed data.
- **Language hints:** Java `signature.initVerify(certFromMessage)` without `CertPathValidator.getInstance("PKIX").validate(path, pkixParams)` · Python `cert.public_key().verify(…)` on an embedded cert · Node `crypto.verify(alg, data, msg.publicKey, sig)` · Go `x509.ParseCertificate(msg.Cert)` without `cert.Verify(x509.VerifyOptions{Roots: pool})` · .NET `new X509Certificate2(msgBytes)` without `X509Chain.Build` · OpenSSL no `X509_verify_cert` / empty `X509_STORE` · libsodium `crypto_sign_verify_detached(sig, m, mlen, pk_from_message)`.
- **Pass criteria:**
  - Verification keys come from a trusted source: a pinned key, a truststore with chain and validity validation, or a key registry bound to the claimed sender.
  - The verified identity is the one used for authorization.
  - Where replay matters, signed messages carry a timestamp, nonce or counter that the receiver checks (time window plus replay cache).
- **Verify before reporting:**
  - An embedded certificate is fine **if** it is chain-validated against a trust anchor and its subject matches the expected sender.
  - Replay is irrelevant for idempotent, non-state-changing messages.
  - mTLS may already authenticate the peer; message signatures are then defense in depth.
- **Secure pattern:** validate the certificate path against the trust store (`PKIXParameters(trustStore)`, plus revocation if required), then `Signature.initVerify(validatedCert)`. Alternatively, pin one key per sender. Put the timestamp and nonce inside the signed or MACed header; reject if `|now − ts| > window` or the nonce was seen before.
- **Insufficient fixes / anti-patterns:**
  - Trusting the CN as written in the message.
  - Accepting any self-signed certificate.
  - Believing "GCM gives authenticity" in hybrid schemes.
  - Putting the timestamp outside the signed data.
- **Rating hints:** likelihood high, since generating your own key pair is trivial. Impact is forged documents, commands or payments, so **High**; **Critical** if signatures guard updates or payments.
- **Fix constraints (for remediation tasks):**
  - Distribute trust anchors or pinned keys to every receiver.
  - Artifacts already signed with self-signed keys must be re-signed or explicitly allow-listed.
  - Allow for clock skew.
  - Replay caches need persistence and bounds across instances.
  - Regression: a message re-signed with an attacker key is rejected; a replayed or expired message is rejected.

### CRYPTO-16 — Constant-time comparison of MACs, tags and digests in verification code

- **Classification:** Kingdom K4 Time and State (timing, as classified by the course) · STRIDE S, T · CWE-208 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P3 — timing side channel, ASVS L3
- **Course:**
  - L03 s.21-22 Exercise 2: an early-exit comparison makes the duration depend on the number of correct characters. That allows left-to-right recovery "much faster than a brute force attack". It is hard over the Internet but "locally or within a LAN is often possible". Fix: always compare all characters.
  - Lab 7 compares MACs with `Arrays.equals(computedMAC, expectedMAC)`; use `MessageDigest.isEqual` instead `[added observation]`.
- **Applies when:** crypto verification code compares a computed MAC, HMAC, tag or digest (webhook/request signatures, MAC'd cookies or URLs, Encrypt-then-MAC containers, stored token hashes) with a received value. Comparisons of passwords, API keys and other plain secrets are **RACE-08**; report them there.
- **Look for:**
  - Variable-time comparisons of MAC or digest values: `==`, `===`, `equals(`, `Arrays.equals(`, `strcmp(`, `memcmp(`, `bytes.Equal(`, `Buffer#equals`, `SequenceEqual(`, `String.Equals(`.
  - Hand-written loops with an early `return false`.
  - Hex or Base64 strings of MACs compared as strings.
  - `[added]` In custom crypto code (which CRYPTO-21 already questions): branches or table lookups indexed by secret data (S-box arrays, `if (keyBit)` loops, early exits in modular exponentiation); ASVS 5.0 11.2.4 (L3).
- **Language hints:** Java `MessageDigest.isEqual(a, b)` · Python `hmac.compare_digest(a, b)` / `secrets.compare_digest` · Node `crypto.timingSafeEqual(a, b)` (throws on a length mismatch, so compare fixed-length digests) · Go `hmac.Equal`, `subtle.ConstantTimeCompare` · .NET `CryptographicOperations.FixedTimeEquals` · C `CRYPTO_memcmp`, `sodium_memcmp` · PHP `hash_equals` · Ruby `Rack::Utils.secure_compare`.
- **Pass criteria:** every MAC, tag or digest comparison in verification code uses a constant-time primitive, or a library `verify` API that compares internally (`Mac`+`isEqual`, `hmac.compare_digest`, AEAD decrypt, `Signature.verify`).
- **Verify before reporting:**
  - Comparing public values (IDs, public-key fingerprints) is not a finding.
  - `Signature.verify`, `hmac.verify`-style APIs and AEAD tag checks are constant-time internally.
  - A DB lookup `WHERE token = ?` is a minor issue: prefer a selector lookup plus constant-time comparison of the hash (CRYPTO-19), and rate it Low.
  - An early length check on fixed-length MACs leaks nothing useful.
- **Secure pattern:** `if (!MessageDigest.isEqual(expectedMac, receivedMac)) throw new SecurityException("invalid");`.
- **Insufficient fixes / anti-patterns:**
  - Adding random sleeps.
  - Comparing `toString()`/hex with `equals`.
  - Case-normalizing MACs before comparing.
- **Rating hints:** likelihood low over the Internet, medium on a LAN or co-located cloud (course). Impact is forgery of the protected item. Usually **Low-Medium**; Medium-High for directly exposed webhook or payment signature checks.
- **Fix constraints (for remediation tasks):**
  - Keep identical success and failure behaviour (error types and messages).
  - Handle length mismatches without leaking exceptions.
  - Regression: valid, invalid and different-length MACs give correct results; a lint/semgrep rule forbids `equals`/`==` on `*mac*|*signature*|*token*` variables.

### CRYPTO-17 — Sensitive data at rest encrypted in the application, keys stored apart from the data

- **Classification:** Kingdom K3 Security Features · STRIDE I · CWE-311, CWE-312 · OWASP A04:2025 (A02:2021), A06:2025 (A04:2021) · typically a *flaw* (missing control).
- **Tier:** P2 — at-rest encryption design, data classification
- **Course:**
  - Credit cards and health data cannot be hashed; they must be encrypted (L04 App s.9-11).
  - DBMS encryption protects DB files on a compromised DB server "but not against SQL injection", because the DBMS decrypts on the fly. So **encrypt in the web application** before data reaches the DBMS, with the key known only to the components that need it.
  - Key storage options (L04 App s.10):
    - entering the key at startup is impractical
    - a **file with minimal permissions** is the practical choice; the attacker needs root
    - an HSM is "not significantly better", because root can still use it
  - Lab 9 Task 3 implementation:
    - `AES/GCM/NoPadding` with a 128-bit key and a **fresh IV per value**
    - format `IV || ciphertext` with a 128-bit tag, Base64-encoded into the existing `varchar(100)`
    - transparent JPA `AttributeConverter` (`@Convert(converter = AESConverter.class)`)
    - key file `db-key` readable only by the app's own user
    - threats covered: SQLi, DB break-in, disk access, a malicious DBA
  - Exam Q4c: keeping the key apart from the encrypted data defeats DB-only compromises.
  - L10 R3/R14: credentials and keys on devices go into the Android Keystore.
- **Applies when:** the application persists highly sensitive data that must be recoverable: PAN/cards, IBAN, national IDs, health data, private messages, third-party credentials or OAuth refresh tokens, personal documents.
- **Look for:**
  - Sensitive fields (`credit|card|pan|cvv|iban|ssn|ahv|passport|diagnos|health|apikey|refresh_token|private`) mapped to plain columns or documents with no converter or encryption.
  - The CVV stored at all `[added: PCI DSS forbids storage after authorization]`.
  - Reliance only on TDE, disk or cloud "encryption at rest" against SQLi or app-level threats.
  - Encryption done in SQL with the key inside the query (`pgp_sym_encrypt(?, 'key')`, `AES_ENCRYPT(…, 'key')`); it shows up in logs and does not stop SQLi.
  - The key in the same DB, table or backup as the ciphertext, or in the repo/classpath. A Lab 9-style `src/main/resources/keystore/db-key` ends up in the JAR and in VCS `[added]`.
  - Converters that swallow key-loading errors (`catch (IOException e) { /* do nothing */ }`), leaving a `null` key at runtime `[added]`.
  - Weak at-rest crypto: ECB, fixed IVs, no integrity (CRYPTO-05/07/08).
- **Language hints:** Java JPA `AttributeConverter` / `@Convert`, Hibernate `@ColumnTransformer(write = "pgp_sym_encrypt(?, '…')")` (DB-side) · Python sqlalchemy-utils `StringEncryptedType(…, engine=AesGcmEngine)` (`AesEngine` is CBC, no integrity `[added]`), `django-fernet-fields`, `django-cryptography` · Node `mongoose-encryption`, MongoDB CSFLE/Queryable Encryption, Prisma middleware · .NET EF Core `ValueConverter`, `IDataProtector.Protect` · Go custom `sql.Scanner` / `driver.Valuer`.
- **Pass criteria:**
  - Highly sensitive, recoverable data is encrypted at the application layer with AEAD and fresh IVs.
  - The key is stored outside the DB and the repo: a file with restrictive permissions, KMS/HSM, or an OS keystore.
  - DB-level encryption is at most an additional layer.
- **Verify before reporting:**
  - Could the data be avoided, tokenized by a payment service provider, or hashed instead? With PSP tokenization no card data is stored, so the check passes; "avoid" is a valid risk treatment.
  - Check deployment artifacts for key-file permissions. If they are absent, mark that part `not_verified`.
  - Over-broad display of decrypted data (Lab 9 shows full card numbers to MARKETING) belongs to DATA/AUTHZ; mention it there.
- **Secure pattern:**
  - A Lab 9 `AESCipherService`: random IV, `GCMParameterSpec(128, iv)`, `IV‖ct`, Base64.
  - Hidden behind a converter.
  - Key loaded from KMS or a protected file.
  - Envelope encryption (data keys wrapped by a KMS master key) `[added]`.
- **Insufficient fixes / anti-patterns:**
  - "DB encryption protects us from SQLi" (L04 App s.9).
  - The key next to the data.
  - A key derived from the record id.
  - Reversible encryption of user passwords (they must be hashed; AUTHN).
- **Rating hints:** plaintext card or health data plus any SQLi or DB access path: likelihood medium (needs another vulnerability or an insider), impact high (mass exposure, PCI), so **High**. Less sensitive personal data: **Medium**.
- **Fix constraints (for remediation tasks):**
  - Migrate existing plaintext rows with a one-off script (Lab 9 `Marketplace_UpdateEncryptedCreditCards.sql`) or lazily on read. The converter must tell plaintext from ciphertext during migration (prefix or version).
  - Size columns for Base64(IV + ct + tag).
  - Search and sort on encrypted columns break; use a blind-index HMAC column `[added]`.
  - Existing backups still hold plaintext.
  - Regression: two inserts of the same value give different ciphertexts in the DB (Lab 9 test); authorized views show plaintext; a DB dump contains no PAN pattern.

### CRYPTO-18 — Keys stored with least privilege, separated by purpose, and rotatable

- **Classification:** Kingdom K3 Security Features · STRIDE I, T · CWE-320, CWE-732, CWE-522 · OWASP A04:2025 (A02:2021) · typically a *flaw*.
- **Tier:** P2 — key storage and rotation; HSM part P3
- **Course:**
  - L04 App s.10: key-storage trade-offs (startup entry, file with minimal permissions, HSM).
  - Lab 9: run the application under its own user id so that only it can read the key file.
  - L09 s.24 notes: a hard-coded key means "changing the key requires changing the code", so rotation is impossible.
  - Principles: least privilege (L06 s.15-16); a backup encryption key readable only by root as separation of privileges (L06 s.19).
  - L10 R14: secure key storage in the Android Keystore; R3: Keystore plus biometric unlock.
  - Keystore vs truststore; PKCS12 storetype; no hard-coded keystore passwords (L07 s.40-46).
  - `[added]` KMS/HSM, envelope encryption, key ids and rotation.
- **Applies when:** the system uses long-lived keys: data encryption keys, signing keys, HMAC secrets, TLS private keys.
- **Look for:**
  - Overly broad access to key files:
    - `chmod 644|666|777` on key files in Dockerfiles or scripts, keys in `/tmp`
    - keys baked into images
    - Kubernetes ConfigMaps instead of Secrets
    - keys in mobile SharedPreferences or external storage (L10 T8/T21), or in browser `localStorage`
  - Keystores with default or empty passwords (`changeit`, `password`, `""`), private keys in truststores, legacy `JKS` instead of `PKCS12` `[added]`.
  - Private keys serialized unencrypted (`ObjectOutputStream.writeObject(privateKey)`) `[added]`.
  - One key for everything: all tenants, encryption + signing + MAC, prod + test.
  - `[added]` Oversharing (ASVS 5.0 11.1.1): a symmetric secret held by more than two parties, or a private key copied to more than one service, host or developer machine (same key file in several deployments or images).
  - No key id or version in ciphertext or token formats, so rotation is impossible; no documented rotation procedure.
  - Keys exposed through env dumps or debug endpoints (`/actuator/env`, `phpinfo()`, crash reports) `[added]`. Report under DATA-15, cross-referenced here.
  - In C, key buffers never wiped after use; use `OPENSSL_cleanse` / `sodium_memzero`. A `memset` that the compiler removes is CFG-15 (L03 s.19, insecure compiler optimization).
- **Language hints:** Java `KeyStore.getInstance("PKCS12")` with the password from a secret store; Android `KeyStore.getInstance("AndroidKeyStore")` + `KeyGenParameterSpec.Builder(…).setUserAuthenticationRequired(true)` · Python `boto3.client("kms")`, `google.cloud.kms`, `azure.keyvault.keys`, `hvac` (Vault) · Node `@aws-sdk/client-kms`, `@google-cloud/kms` · Go `aws-sdk-go-v2/service/kms`, `cloud.google.com/go/kms` · .NET `ProtectedData.Protect` (DPAPI), ASP.NET Core Data Protection `PersistKeysTo*` / `ProtectKeysWith*`, Azure `KeyClient`/`CryptographyClient` · C `OPENSSL_cleanse`, `sodium_memzero`, `sodium_mlock`.
- **Pass criteria:**
  - Keys live in KMS/HSM/an OS keystore, or in files readable only by the service account.
  - Keys are separate per purpose and per environment.
  - Formats carry key ids so rotation is possible, and a rotation procedure exists or is at least technically possible.
  - Keystore passwords are neither hard-coded nor defaults.
- **Verify before reporting:**
  - Review the deployment config in the repo (k8s manifests, Terraform, Dockerfiles). If it is absent, mark `not_verified` and state the assumption; controls not visible in code or config don't count.
  - A small single-service app with a permission-restricted key file passes. The course says it is "often done this way in practice".
  - Report once, by owner:
    - Loose key-file permissions and default or placeholder keystore passwords in provisioning are **DATA-03**.
    - Key files created with loose permissions at runtime are **FILE-11**.
    - Keys in mobile storage are MOB.
    - CRYPTO-18 owns the key-management design: storage mechanism vs. what the key protects, separation by purpose, key ids, rotation, and zeroization in native code.
- **Secure pattern:** envelope encryption. Generate a per-record or per-table data key with a CSPRNG and wrap it with a KMS master key. At ASVS L3, cryptographic operations run in an isolated module (vault transit, KMS, HSM), so the app never holds the master key (ASVS 5.0 13.3.1, 13.3.3) `[added]`. Use a ciphertext header `{version, keyId, iv}` and a keyset with rotation (Tink, Data Protection API) `[added]`.
- **Insufficient fixes / anti-patterns:**
  - An HSM as a silver bullet ("not significantly better" if root can use it, L04 App s.10).
  - Rotation by "decrypt everything and re-encrypt in one transaction" without key ids.
  - The master key stored next to the wrapped keys.
- **Rating hints:** usually **Medium**, because this amplifies other bugs: one file read, LFI or container escape yields the key. **High** if the key is world-readable or on storage shared with untrusted apps (L10 T21).
- **Fix constraints (for remediation tasks):**
  - Introducing key ids changes the format: readers must accept "no key id" as the legacy key.
  - Rotation needs a dual-read period. Keep old keys for decryption until all data and backups are re-encrypted or expired.
  - Regression: data written under key v1 still decrypts after rotating to v2; new writes carry v2.

### CRYPTO-19 — Non-password secrets and tokens stored as hashes, not in plaintext

- **Classification:** Kingdom K3 Security Features · STRIDE I, S · CWE-312, CWE-522 · OWASP A04:2025 (A02:2021) · typically a *flaw*.
- **Tier:** P2 — token-at-rest hashing needs data model
- **Course:**
  - Store passwords only as hashes: a state-of-the-art hash, salt ≥ 64 bits, many rounds (L04 App s.6-8; that part belongs to AUTHN).
  - `[derived]` The same threat model applies to other bearer secrets the server only needs to *verify*: DB disclosure through SQLi, a malicious admin or backups (L04 App s.7). Examples: API keys, reset and verification tokens, remember-me and refresh tokens, recovery codes.
  - "Hashing makes impact significantly less dramatic" (L04 App s.7).
  - Exam Q2e: an unkeyed hash is not a MAC. For **low-entropy** codes, use HMAC with a server-side key (pepper) `[added]`.
- **Applies when:** the server persists long-lived bearer secrets that it only verifies.
- **Look for:**
  - Columns or collections named `token|api_key|apikey|reset|verification|remember|refresh|recovery|otp|invite` that hold raw values.
  - Lookups `WHERE token = ?` with the raw token.
  - Tokens written to logs.
  - MD5/SHA-1 of low-entropy codes.
  - Reversible encryption where only verification is needed.
  - "Show API key again" features, which imply plaintext storage.
- **Language hints:** Java `MessageDigest.getInstance("SHA-256").digest(token)` · Python `hashlib.sha256(token).hexdigest()`, `hmac.new(pepper, code, "sha256")` · Node `createHash("sha256")`, `createHmac("sha256", pepper)` · Go `sha256.Sum256`, `hmac.New(sha256.New, pepper)` · .NET `SHA256.HashData`, `HMACSHA256.HashData(pepper, code)` · Django `PasswordResetTokenGenerator` (stateless HMAC: nothing stored).
- **Pass criteria:**
  - The stored verifier is SHA-256 of a high-entropy token (≥ 128 bits), or HMAC-SHA-256 with a server key for low-entropy codes.
  - The token is shown to the user once.
  - Comparison is constant-time (CRYPTO-16).
  - User passwords are handled under AUTHN.
- **Verify before reporting:**
  - Stateless signed tokens store nothing: `pass` or `na`.
  - Secrets the system must *use* (outbound API credentials, webhook signing keys) cannot be hashed; apply CRYPTO-17 encryption instead.
  - Short-lived one-time codes in Redis with a TTL of minutes are **Low**.
- **Secure pattern:** store `(selector, sha256(validator))`. On use, look up by selector and compare hashes in constant time `[added: split-token pattern]`.
- **Insufficient fixes / anti-patterns:**
  - Encrypting tokens with a key stored beside them.
  - Unkeyed MD5/SHA of 6-digit codes, which are trivially brute-forced; use HMAC with a secret key plus attempt limits.
- **Rating hints:** likelihood medium (needs DB read access: SQLi, backup, insider). Impact is account takeover or API impersonation for all users, so **Medium-High**.
- **Fix constraints (for remediation tasks):**
  - Hash existing tokens in place during migration so they keep working, or invalidate them and re-issue (communicate API-key rotation to clients).
  - Remove any "reveal again" UI.
  - Regression: the DB holds no raw token; an issued token authenticates; a modified token is rejected.

### CRYPTO-20 — Crypto APIs used correctly: finalization, tag handling, uniform errors

- **Classification:** Kingdom K2 API Abuse · STRIDE T, I · CWE-325, CWE-252, CWE-203, CWE-209 · OWASP A04:2025 (A02:2021) · typically a *bug*.
- **Tier:** P2 — API misuse, padding oracles need expertise
- **Course:**
  - "The final step always must be a call of `doFinal`" (L07 s.19-24). It pads, removes padding, computes and appends the GCM/CCM tag and flushes buffered bytes. Stream ciphers still need `doFinal`.
  - `update` returns a new array each call: store or append every output (L07 s.19-20; Lab 7 pitfall).
  - `updateAAD` must come before the data (Lab 7 §3.3).
  - "To use the Cipher class correctly (and securely!), one really must understand how it works" (L07 s.58 notes).
  - In DECRYPT_MODE the IV must be passed; an implicit IV must be read via `getParameters()` (L07 s.61).
  - Course demo code returns `"" + e` and prints stack traces. `[added]` Error details from decryption can act as padding oracles (K5 information leakage, L03 s.15).
- **Applies when:** code calls low-level, multi-part cipher or MAC APIs rather than one-shot high-level AEAD APIs.
- **Look for:**
  - Finalization problems:
    - `update` loops with no `doFinal`/`final()`/`finalize()`/`EVP_*Final_ex`
    - `CipherOutputStream` / `CryptoStream` never closed or flushed (`FlushFinalBlock`)
    - `update` return values ignored or overwritten
  - Tag problems:
    - Node `getAuthTag()` never called
    - OpenSSL `EVP_CTRL_GCM_GET_TAG` missing
    - the tag not set before final on decrypt (`setAuthTag`, `EVP_CTRL_GCM_SET_TAG`)
    - AAD supplied after the data, or on only one side
  - Distinct client-visible errors for `BadPaddingException`, MAC failure and length errors; MAC checked only after unpadding.
  - Binary ciphertext stored in a `String` (`new String(ciphertext)`), or keys built with `getBytes()` without a charset `[added]`.
  - Shared `Cipher`/`Mac` instances used across threads are **RACE-02**; cross-reference only.
- **Language hints:** Java `cipher.update(` with no `doFinal(` on the same object · `new String(cipher.doFinal(…))` for ciphertext · `catch (BadPaddingException e) { return "bad padding"; }` · Python `encryptor.update(d)` without `encryptor.finalize()`, a missing `decryptor.finalize_with_tag(tag)` · Node `decipher.update()` without `decipher.final()`, missing `getAuthTag`/`setAuthTag`/`setAAD` · .NET `TransformBlock` without `TransformFinalBlock`, `CryptoStream` without `FlushFinalBlock()` or dispose · OpenSSL missing or unchecked `EVP_EncryptFinal_ex` / `EVP_DecryptFinal_ex`, `EVP_CTRL_GCM_SET_TAG` set after the final call.
- **Pass criteria:**
  - Every multi-part operation finalizes.
  - Tags are created, stored and verified, and AAD is consistent on both sides.
  - Ciphertext is handled as bytes (Base64 when stored as text).
  - All decrypt/verify failures map to one generic error, and details are logged server-side without secrets.
- **Verify before reporting:**
  - High-level APIs (`AESGCM`, `Fernet`, libsodium `*_easy`, Tink, `gcm.Seal`/`Open`) handle this internally and pass. Check that tests cover the round trip.
  - Report once: distinguishable decrypt/verify errors (padding/MAC oracles) are recorded here and cross-referenced to ERR-10, which owns non-crypto oracles. Generic stack-trace leakage is ERR-02.
- **Secure pattern:** one-shot `doFinal(all)`, or `CipherInputStream`/`CipherOutputStream` in try-with-resources (L07 s.22-24, Lab 7). Wrap every crypto failure in one exception type.
- **Insufficient fixes / anti-patterns:**
  - Returning `e.getMessage()` of crypto exceptions to clients.
  - `printStackTrace()` in crypto paths (course demo simplifications).
- **Rating hints:**
  - A missing final or tag means integrity loss or data corruption: **Medium**.
  - Distinguishable decryption errors on an attacker-reachable endpoint (padding oracle) allow full plaintext recovery `[added]`: **High**.
- **Fix constraints (for remediation tasks):**
  - Data written by the buggy code (missing last block or tag) may need a tolerant legacy reader.
  - Clients may rely on old error texts.
  - Regression: round-trip for lengths 0, 1, 15, 16, 17 and 1 MB; a tamper test; every decryption failure kind produces an identical error response.

### CRYPTO-21 — No home-made crypto or deprecated crypto libraries; crypto agility possible

- **Classification:** Kingdom K3 Security Features (don't invent security functions) / K6 Code Quality (deprecated code) · STRIDE I, T · CWE-327, CWE-1240, CWE-477, CWE-1104 · OWASP A04:2025 (A02:2021), A03:2025 (A06:2021) · a *flaw* for home-made designs, a *bug* for deprecated API use.
- **Tier:** P2 — home-made crypto quick; agility part P3
- **Course:**
  - "You shouldn't invent your own security functions … especially cryptography: you'll most likely fail" (L03 s.12).
  - "Don't invent or implement your own cryptographic algorithms or secure communication protocols!" (L07 s.53).
  - Re-use proven components (L06 s.23). Lab 7 intro: it is "not reasonable to completely implement ciphers".
  - Proprietary ciphers fall to reverse engineering, e.g. DVD CSS (L06 s.27).
  - Replace deprecated components, deprecated "also due to security defects" (L03 s.17).
  - JCA providers: decide deliberately who chooses the provider (programmatic vs `java.security`), and `NoSuchAlgorithmException` must not silently degrade (L07 s.6, s.11; Lab 7 §3 sidenote).
- **Applies when:** the project contains crypto code; especially custom `encrypt()/decrypt()/hash()/sign()` helpers or custom secure channels.
- **Look for:**
  - Home-made primitives or protocols:
    - XOR with a key, shift or Caesar "ciphers"
    - Base64/hex/URL encoding called "encryption" or "obfuscation"
    - custom block/stream ciphers, padding or MACs (`sha256(key + msg)` is length-extendable `[added]`)
    - a custom key exchange or "secure channel" over sockets instead of TLS
    - custom PRNGs (LCGs), hand-rolled RSA/bignum code, self-written "constant-time" compares
    - home-made RSA key generation (own prime search, `p` and `q` drawn close together) that can produce Fermat-factorable keys (ASVS 5.0 11.6.1) `[added]`
  - Deprecated or unmaintained libraries and APIs:
    - Python `pycrypto` (PyPI package)
    - Node `crypto.createCipher`/`createDecipher` (removed in Node 22) and `crypto-js` (unmaintained; passphrase mode = MD5 KDF + CBC, no MAC `[added]`)
    - .NET `RijndaelManaged`, `*CryptoServiceProvider`, `SHA1Managed`, `PasswordDeriveBytes`
    - PHP `mcrypt_*`
    - OpenSSL low-level `AES_*`/`RSA_*` APIs (deprecated in 3.0), and OpenSSL 1.x
    - Go `golang.org/x/crypto/openpgp`, `crypto/dsa`
    - outdated Bouncy Castle (`bcprov-jdk15on`)
  - Provider handling: `catch (NoSuchAlgorithmException e)` returning `null` or a weaker cipher; `Security.insertProviderAt(…, 1)` without reason.
  - No agility: algorithm names hard-wired in many places, and no version or algorithm id in stored formats. Fixing CRYPTO-05/07..13 would then require a big-bang migration. `[added]` NIST CSWP 39 (Crypto Agility) and ASVS 5.0 11.2.2 expect algorithms and keys to be swappable and data re-encryptable; the post-quantum part is CRYPTO-22.
- **Language hints:** grep `xor|\^\s*key|rot13|caesar|obfuscat|scramble|base64.*(encrypt|secret)` in non-library code · Python `from Crypto.Cipher` with `pycrypto` in requirements · Node `createCipher(`, `require("crypto-js")` · .NET `new RijndaelManaged()`, `new TripleDESCryptoServiceProvider()` · PHP `mcrypt_encrypt(` · C `AES_set_encrypt_key(`, `RSA_public_encrypt(` (pre-EVP APIs) · Java `Security.addProvider(`/`insertProviderAt(`, `getInstance(…, "BC")` with an old `bcprov` version.
- **Pass criteria:**
  - Only vetted libraries are used: JCA/JSSE, `cryptography`, PyCryptodome, libsodium, Go `crypto/*` + `x/crypto`, modern .NET classes, OpenSSL 3 EVP, Tink.
  - No custom primitives or protocols.
  - Crypto lives in one central module ("implement security-critical functions only once", L06 s.23) with versioned formats.
  - A missing algorithm fails closed.
- **Verify before reporting:**
  - Thin wrappers that call vetted primitives correctly are the recommended pattern, not a finding.
  - Base64 used purely as transport encoding is fine.
  - Educational or test code is not a finding.
  - Report once, by owner:
    - Deprecated *crypto* APIs and libraries are recorded here and cross-referenced to CFG-14.
    - Non-crypto deprecated APIs and EOL runtimes are CFG-14.
    - Known CVEs in crypto libraries are CFG-12.
- **Secure pattern:** misuse-resistant high-level APIs (libsodium `crypto_secretbox_easy`/`crypto_box_seal`, Tink `Aead`, `cryptography` `AESGCM`/Fernet, JCA `AES/GCM/NoPadding`) behind one `CryptoService` with an envelope `{v, alg, kid, iv, ct}`.
- **Insufficient fixes / anti-patterns:**
  - Obfuscation as protection (L06 s.27).
  - Secret proprietary algorithms.
  - Code copied from forums `[added]`.
- **Rating hints:**
  - Home-made crypto protecting sensitive data: likelihood high (reverse engineering, known attacks), impact high, so **High**.
  - Deprecated but correctly used APIs: **Low** (hygiene), unless the deprecation reason is a weakness. For example `createCipher` means a weak KDF and no IV, so **Medium-High**.
- **Fix constraints (for remediation tasks):**
  - Replacing home-made crypto changes the data format: plan a dual-read migration.
  - Library upgrades can change defaults (OAEP hash, PBKDF2 iterations, GCM IV size): pin explicit parameters to keep interop.
  - Regression: known-answer and round-trip tests for the replacement; legacy data decrypts through the legacy path; the dependency scanner (OWASP Dependency-Check, pip-audit, npm audit, govulncheck) is clean for the crypto libraries.

### CRYPTO-22 — Cryptographic inventory and post-quantum migration readiness [added]

- **Classification:** Kingdom K3 Security Features · STRIDE I, S · CWE-327, CWE-1240 · OWASP A04:2025 (A02:2021) · typically a *flaw* (missing plan or agility by design).
- **Tier:** P3 — deadlines are 2030/2035 with no current exploit; long-lived confidential data or signatures raise the priority
- **Course:** not taught `[added]`. Builds on the course's agility and "re-use proven components" lessons (CRYPTO-21; L06 s.23). Sources: ASVS 5.0 11.1.2 (L2), 11.1.3, 11.1.4 (L3), 11.2.2; NIST IR 8547 final (2026-10-27), FIPS 203 ML-KEM / 204 ML-DSA / 205 SLH-DSA (2024-08-13), SP 800-227, CSWP 39.
- **Applies when:** the project uses public-key cryptography (key exchange, key wrap, signatures, TLS configuration in code), or stores encrypted or signed data that must stay protected beyond 2030.
- **Look for:**
  - No committed crypto inventory (CBOM, e.g. CycloneDX `cryptographic-asset`, or a table in `SECURITY.md`/design docs), or one that misses algorithms, keys or certificates found by the CRYPTO hunting grep.
  - Harvest-now-decrypt-later exposure: RSA key wrap, ECDH/X25519 (`crypto_box`, ECIES) protecting archives, backups or records that must stay confidential beyond 2030, with no hybrid or ML-KEM path.
  - Code or config pinning classical-only TLS groups (`groups`, Node `ecdhCurve`, Go `CurvePreferences`, OpenSSL `SSL_CTX_set1_groups_list`, nginx `ssl_ecdh_curve`). On Go ≥ 1.24 or OpenSSL ≥ 3.5 this disables the default hybrid `X25519MLKEM768`.
  - Long-lived signing keys (code, firmware or update signing; documents valid past 2035) that are RSA/ECDSA only, with no ML-DSA, SLH-DSA or LMS/XMSS plan.
  - Algorithm names hard-wired across many modules. Missing algorithm or key ids in stored formats are recorded under CRYPTO-21.
- **Language hints:** Go `tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}` (drops `tls.X25519MLKEM768`) · Node `tls.createServer({ ecdhCurve: 'X25519:P-256' })` · OpenSSL `SSL_CTX_set1_groups_list(ctx, "X25519:P-256")` · Java JSSE `jdk.tls.namedGroups` · Python `ssl.SSLContext.set_ecdh_curve(` · liboqs / `oqs-provider`, Bouncy Castle `MLKEM`/`MLDSA`, Go `crypto/mlkem` (1.24+) as evidence of a migration path.
- **Pass criteria:** an inventory exists and matches the code. Long-term confidentiality and long-lived signatures have a documented post-quantum migration path (hybrid key establishment allowed per SP 800-56C/800-227). Code does not disable PQ-hybrid groups that the runtime supports.
- **Verify before reporting:**
  - Today's classical algorithms at adequate sizes are **not** a vulnerability. Report missing readiness as `partial`/info unless data with a confidentiality horizon beyond 2030 is involved.
  - Short-lived data (sessions, OTPs, caches) has no harvest-now-decrypt-later relevance.
  - TLS terminated outside the repo: `not_verified` for the group configuration.
  - Library-default groups (no pinning) pass; the runtime decides.
- **Secure pattern:** keep a CBOM next to the code; one central crypto module with versioned formats (CRYPTO-21); leave TLS group defaults alone or list `X25519MLKEM768` first; for long-term archives wrap data keys with hybrid X25519+ML-KEM-768 (ML-KEM-768 is NIST's default); plan ML-DSA or SLH-DSA for signatures that must verify after 2035.
- **Insufficient fixes / anti-patterns:**
  - "Increase RSA to 4096": IR 8547 deprecates every RSA size.
  - Home-made PQ or hybrid combiners instead of vetted libraries (CRYPTO-21).
  - Pure-PQ replacement without hybrid fallback where interop or maturity is a concern.
  - An inventory written once and never compared with the code.
- **Rating hints:** usually **Low** or info. **Medium** when records with a long confidentiality horizon (health, identity, state secrets) are wrapped only with RSA/ECDH, or when code actively disables available hybrid groups. Likelihood is low today and grows towards 2030.
- **Fix constraints (for remediation tasks):**
  - Keep interop with peers that lack PQ support: hybrid groups negotiate down to classical ones.
  - Larger keys and ciphertexts (ML-KEM-768 encapsulation 1088 B, ML-DSA-65 signatures 3309 B) need field, header and MTU checks.
  - Regression: TLS handshake with a PQ-capable and a classical peer both succeed; data wrapped under the new scheme round-trips; legacy data still decrypts.

## Algorithm & parameter quick reference

Verdicts (course statements unless marked `[added]`):

| Primitive | Recommended | Acceptable (with conditions) | Insecure / avoid |
|---|---|---|---|
| Symmetric encryption | AES-GCM (128/256-bit key, 128-bit tag); ChaCha20-Poly1305 / XChaCha20-Poly1305 `[added]` | Legacy only `[added]`: AES-CBC (random IV) or AES-CTR **plus** HMAC-SHA-256, Encrypt-then-MAC over header‖IV‖ct (Lab 7; course: acceptable; A04:2025 and ASVS 5.0 11.3.2 now prefer AEAD, so new designs use AEAD); CHACHA20 + MAC; SEED via BC; AES-SIV / AES-GCM-SIV for deterministic needs `[added]` | ECB (incl. Java bare `"AES"`); CBC/CTR/stream without MAC; DES; 3DES/DESede, Blowfish, RC2 `[added]`; RC4 |
| IV / nonce / tag | fresh CSPRNG value per encryption; GCM 12-B nonce `[added]` with 128-bit tag; ChaCha20 12-B nonce, counter 1; XChaCha20 24 B `[added]` | 16-B IV for AES-GCM (Lab 7/9, works in Java); unique counters that never restart | constant, zero or derived IV; Cipher reused after `doFinal`; tag under 96 bits `[added]`; random nonces with 8-B-nonce ciphers |
| Public-key encryption | hybrid scheme: AEAD data + RSA-OAEP (≥ 2048) key wrap; X25519 `crypto_box_seal` `[added]`; for data that must stay confidential after 2030, a hybrid or ML-KEM (FIPS 203) path `[added]` | RSA-OAEP with SHA-1/MGF1-SHA1 (Java `OAEPPadding` default) | RSA PKCS#1 v1.5 encryption, Java bare `"RSA"`, `NoPadding`, RSA over bulk data |
| Signatures | `SHA256withRSA`, `SHA512withRSA`, `SHA3-256withRSA`, `SHA256withECDSA` (P-256), Ed25519 `[added]` | RSA PKCS#1 v1.5 for signatures ("v1.5 is fine"), RSA-PSS | `SHA1withRSA`, MD5withRSA, RSA/DSA ≤ 1024 |
| Hash | SHA-256, SHA-512, SHA3-256, SHA3-512 | SHA-384, BLAKE2/BLAKE3 `[added]` | MD5, SHA-1 (for security purposes) |
| MAC | HMAC-SHA-256/512, HMAC-SHA3-256/512 | HMAC-SHA1 for legacy interop or TOTP `[added]`; Poly1305 inside AEAD | an unkeyed hash used as "MAC" (Exam Q2e); `H(key‖msg)` `[added]`; HMAC-MD5 |
| Randomness | OS CSPRNG (`new SecureRandom()`, `secrets`, `crypto.randomBytes`, `crypto/rand`, `RandomNumberGenerator`, `RAND_bytes`, `randombytes_buf`) | `SecureRandom.getInstance("DRBG")` `[added]`; `SHA1PRNG` unseeded (course: "usually shouldn't") | `java.util.Random`, `Math.random`, `rand()`, Python `random`, Go `math/rand`, `System.Random`; time/PID seeds |
| Key derivation | Argon2id, scrypt; HKDF for high-entropy input and key separation | PBKDF2-HMAC-SHA256 ≥ 600k iterations `[added]`, random salt ≥ 128 bits | raw password/string as key; a single SHA-256; `EVP_BytesToKey`; Node `createCipher`; zero-padding or truncating keys (Exam Q2e); one key for enc+MAC |
| Key sizes | AES-256; RSA ≥ 3072 `[added]` (ASVS 5.0 L2); EC P-256 / X25519 / Ed25519 | AES-128/192; RSA-2048 (course default). `[added]` All RSA/ECC sizes: deprecated after 2030, disallowed after 2035 (NIST IR 8547 final); plan ML-KEM/ML-DSA migration (CRYPTO-22), not a finding today | RSA/DSA/DH ≤ 1024 (GPG example, L06 s.24); DES-56; EC < 224 bits |
| TLS | TLS 1.3 (hybrid `X25519MLKEM768` where the runtime offers it `[added]`); TLS 1.2 with ECDHE + AEAD (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `…_AES_256_GCM_SHA384`); full chain + hostname validation | JSSE default list incl. `TLS_RSA_WITH_AES_*_CBC_SHA256` (course: shown as default; `[added]` no forward secrecy and CBC, which A04:2025 says to drop: do not pin these explicitly) | SSL 2/3, TLS 1.0/1.1; NULL/EXPORT/anon/RC4/DES/3DES/MD5 suites; disabled certificate or hostname checks |
| Key storage | KMS/HSM/OS keystore; envelope encryption `[added]` | file outside repo, readable only by the service user (Lab 9; L04 App s.10) | key in source, binary, repo or DB next to the data; logged keys |

API strings to grep (OK → BAD):

| Primitive | Java JCA | Python `cryptography` / PyCryptodome | Node `crypto` | Go `crypto/*` | .NET `System.Security.Cryptography` | OpenSSL C | libsodium |
|---|---|---|---|---|---|---|---|
| AEAD vs weak mode | OK `Cipher.getInstance("AES/GCM/NoPadding")` + `GCMParameterSpec(128, iv)`, `"ChaCha20-Poly1305"` · BAD `"AES"`, `"AES/ECB/PKCS5Padding"`, `"AES/CBC/PKCS5Padding"` without `Mac`, `"DESede/…"`, `"RC4"` | OK `AESGCM(k).encrypt(n, pt, aad)`, `ChaCha20Poly1305`, `Fernet`, `AES.new(k, AES.MODE_GCM, nonce=n)` · BAD `modes.ECB()`, `AES.MODE_ECB`, `modes.CBC(iv)` without HMAC, `TripleDES`, `ARC4`, `DES3.new` | OK `createCipheriv('aes-256-gcm', k, iv)` + `getAuthTag()`/`setAuthTag()`, `'chacha20-poly1305'` · BAD `'aes-128-ecb'`, `createCipher(`, `'aes-256-cbc'` without HMAC, `'des-ede3-cbc'`, `'rc4'` | OK `cipher.NewGCM(b)`, `chacha20poly1305.NewX(k)` · BAD per-block `b.Encrypt` loop (ECB), `cipher.NewCBCEncrypter`/`NewCTR` without HMAC, `des.NewTripleDESCipher`, `rc4.NewCipher` | OK `new AesGcm(key, 16)`, `ChaCha20Poly1305` · BAD `CipherMode.ECB`, `Aes.Create()` (CBC) without HMAC, `TripleDES.Create()`, `DES.Create()`, `RijndaelManaged` | OK `EVP_aes_256_gcm()` + `EVP_CTRL_GCM_GET_TAG`/`SET_TAG` · BAD `EVP_aes_128_ecb()`, `AES_ecb_encrypt`, `EVP_des_ede3_cbc()`, `EVP_rc4()` | OK `crypto_aead_xchacha20poly1305_ietf_encrypt`, `crypto_secretbox_easy` · BAD `crypto_stream_xor` alone |
| IV / nonce | OK `SecureRandom.nextBytes(iv)` per message · BAD `new IvParameterSpec(new byte[16])`, `static final byte[] IV` | OK `os.urandom(12)` · BAD `b"\0"*16`, module-level nonce | OK `crypto.randomBytes(12)` · BAD `Buffer.alloc(16)` | OK `io.ReadFull(rand.Reader, nonce)` · BAD zero `make([]byte, n)` | OK `RandomNumberGenerator.Fill(nonce)` · BAD `aes.IV = new byte[16]` | OK `RAND_bytes(iv, 12)` · BAD `unsigned char iv[16] = {0}` | OK `randombytes_buf(n, sizeof n)` |
| RSA encryption | OK `"RSA/ECB/OAEPPadding"`, `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"` · BAD `"RSA"`, `"RSA/ECB/PKCS1Padding"`, `"RSA/ECB/NoPadding"` | OK `padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)`, `PKCS1_OAEP.new(k)` · BAD `padding.PKCS1v15()` for encrypt, `Crypto.Cipher.PKCS1_v1_5` | OK `RSA_PKCS1_OAEP_PADDING` + `oaepHash: 'sha256'` · BAD `RSA_PKCS1_PADDING`, `RSA_NO_PADDING` | OK `rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, m, nil)` · BAD `rsa.EncryptPKCS1v15` | OK `RSAEncryptionPadding.OaepSHA256` · BAD `RSAEncryptionPadding.Pkcs1`, `RSACryptoServiceProvider.Encrypt(m, false)` | OK `RSA_PKCS1_OAEP_PADDING` via `EVP_PKEY_CTX_set_rsa_padding` · BAD `RSA_PKCS1_PADDING`, `RSA_NO_PADDING` | OK `crypto_box_seal` (no RSA) |
| Hash / signature | OK `MessageDigest.getInstance("SHA-256")`/`"SHA3-256"`, `Signature.getInstance("SHA256withRSA")`/`"Ed25519"` · BAD `"MD5"`, `"SHA1"`, `"SHA1withRSA"` | OK `hashes.SHA256()`, `hashlib.sha256` · BAD `hashlib.md5`, `hashlib.sha1`, `hashes.MD5()`, `hashes.SHA1()` | OK `createHash('sha256')`, `crypto.sign('sha256', …)` · BAD `createHash('md5')`, `createHash('sha1')`, `'RSA-SHA1'` | OK `sha256.Sum256`, `ed25519.Sign` · BAD `md5.Sum`, `sha1.Sum` | OK `SHA256.HashData`, `SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)` · BAD `MD5.Create()`, `SHA1.Create()` | OK `EVP_sha256()`, `EVP_DigestSign*` · BAD `EVP_md5()`, `EVP_sha1()`, `MD5(`, `SHA1(` | OK `crypto_generichash`, `crypto_sign_detached` |
| MAC + compare | OK `Mac.getInstance("HmacSHA256")` + `MessageDigest.isEqual` · BAD `Arrays.equals(mac, exp)`, `"HmacMD5"` | OK `hmac.new(k, m, hashlib.sha256)` + `hmac.compare_digest` · BAD `==` | OK `createHmac('sha256', k)` + `crypto.timingSafeEqual` · BAD `===`, `buf.equals` | OK `hmac.New(sha256.New, k)` + `hmac.Equal` · BAD `bytes.Equal` | OK `HMACSHA256.HashData(k, m)` + `CryptographicOperations.FixedTimeEquals` · BAD `SequenceEqual` | OK `EVP_MAC` / `HMAC(EVP_sha256(), …)` + `CRYPTO_memcmp` · BAD `memcmp` | OK `crypto_auth` / `crypto_auth_verify`, `sodium_memcmp` |
| Randomness | OK `new SecureRandom()`, `KeyGenerator` · BAD `new Random(`, `Math.random()`, `ThreadLocalRandom` | OK `secrets.token_bytes`, `os.urandom`, `get_random_bytes` · BAD `random.*`, `numpy.random` | OK `crypto.randomBytes`, `crypto.randomInt` · BAD `Math.random()` | OK `crypto/rand` `rand.Read` · BAD `math/rand` | OK `RandomNumberGenerator.GetBytes` · BAD `new Random()` | OK `RAND_bytes(b, n) == 1` · BAD `rand()`, `srand(time(NULL))`, `RAND_pseudo_bytes` | OK `randombytes_buf` |
| KDF | OK `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")` + `PBEKeySpec(pw, salt, 600000, 256)` · BAD `new SecretKeySpec(pw.getBytes(), "AES")` | OK `Scrypt`, `PBKDF2HMAC`, `HKDF`, argon2-cffi · BAD `sha256(pw).digest()` as key | OK `scryptSync`, `pbkdf2Sync(…, 'sha256')`, `hkdfSync` · BAD `createCipher(alg, pw)` | OK `argon2.IDKey`, `scrypt.Key`, `pbkdf2.Key`, `hkdf.New` · BAD `[]byte(password)` as key | OK `Rfc2898DeriveBytes.Pbkdf2(pw, salt, 600000, HashAlgorithmName.SHA256, 32)`, `HKDF.DeriveKey` · BAD `PasswordDeriveBytes`, `new Rfc2898DeriveBytes(pw, salt)` | OK `PKCS5_PBKDF2_HMAC(…, EVP_sha256(), …)`, `EVP_KDF` HKDF · BAD `EVP_BytesToKey` | OK `crypto_pwhash` (Argon2id), `crypto_kdf_derive_from_key` |
| TLS validation | BAD empty `checkServerTrusted`, `HostnameVerifier` returning `true`, raw `SSLSocket` without `setEndpointIdentificationAlgorithm("HTTPS")` | BAD `verify=False`, `ssl.CERT_NONE`, `check_hostname = False`, `_create_unverified_context()` | BAD `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` | BAD `InsecureSkipVerify: true`, `ClientAuth: tls.RequestClientCert` for mandatory mTLS | BAD `ServerCertificateCustomValidationCallback = (…) => true`, `DangerousAcceptAnyServerCertificateValidator` | BAD `SSL_VERIFY_NONE`, no `SSL_set1_host`, `CURLOPT_SSL_VERIFYPEER` 0 | n/a |
| TLS version | OK defaults, `SSLContext.getInstance("TLSv1.3")` · BAD `"SSL"`, `"SSLv3"`, `"TLSv1"`, `"TLSv1.1"` | OK `ctx.minimum_version = ssl.TLSVersion.TLSv1_2` · BAD `ssl.PROTOCOL_TLSv1`, `ssl.PROTOCOL_TLSv1_1` | OK `minVersion: 'TLSv1.2'` · BAD `secureProtocol: 'TLSv1_method'` | OK `MinVersion: tls.VersionTLS12` · BAD `tls.VersionTLS10`, `tls.VersionTLS11` | OK `SslProtocols.None` (OS default), `Tls12`, `Tls13` · BAD `Ssl3`, `Tls`, `Tls11` | OK `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)` · BAD `SSLv3_method()`, `TLSv1_method()`, `@SECLEVEL=0` | n/a |

## Course lessons & pitfalls (quick reference)
- **Implicit defaults:** `Cipher.getInstance("AES")` = `AES/ECB/PKCS5Padding` and `"RSA"` = `RSA/ECB/PKCS1Padding`. Always spell out `Alg/Mode/Padding` and pass IV/parameters explicitly (L07 s.17, s.27, s.61).
- **ECB:** "ECB Mode is Evil"; use at least CBC with a random IV, better GCM (L07 s.25, s.59-61). `[added]` Today GCM or another AEAD is the default; CBC+HMAC only for legacy formats (A04:2025). `RSA/ECB/OAEPPadding` is fine, because "ECB" is meaningless for RSA.
- **Integrity:** never encrypt without it.
  - Use GCM (128-bit tag, header as AAD via `updateAAD` before the data) or Encrypt-then-MAC over header + ciphertext.
  - Even the course's AESTest/HybridTest are labelled insecure for lacking it (L07 s.56, s.65; Lab 7 §3).
  - An **unkeyed hash is not integrity protection**, because the attacker recomputes it (Exam Q2e).
- **`doFinal`:** it is mandatory (padding, tag, buffered bytes), and it **resets the Cipher**, so reusing the object reuses the IV/keystream (L07 s.20 notes).
  - Chunking with `update` does not change the output.
  - Output sizes help sanity-check formats: CBC 16 B → 32 B; GCM 8 B → 24 B; RSA output = modulus (2048 → 256 B); hybrid file = 256 B wrapped key + ciphertext (L07 s.21, s.68).
- **Hybrid encryption:** GCM gives no sender authentication, because the key transport is unauthenticated. Add a MAC or signature, plus a timestamp or nonce against replay (Lab 7 §3 and final remarks; L10 R13).
- **Lab 7 framework pitfalls**, usable as a review template for any crypto container format:
  - it decrypts and writes the plaintext despite a failed MAC/signature
  - the header picks `N` or `RC4` (downgrade)
  - it verifies with the certificate shipped in the message
  - it compares MACs with `Arrays.equals`
  - it uses the password as the raw HMAC key
  - it prints the key and IV
- **Randomness:** `java.util.Random` is "not intended for cryptographic applications" (L07 s.12). Predictable seeding (Planet Poker, Netscape) is a *design flaw*: exploitable without a break-in and virtually undetectable (L01 s.26, L03 s.12).
- **Keys from strings or passwords** fall to dictionary attacks (L07 s.16). Zero-padding or truncating keys and using one key for encryption + MAC are exam-level flaws (Exam Q2e).
- **JSSE:** its defaults are secure (TLS 1.2/1.3, strong suites), so don't override them. `SSLContext.getInstance("TLSv1.2")` sets the *highest* version.
  - Per the course, JSSE socket code does **not** check the hostname (nor validity or revocation) automatically (L07 s.32-52).
  - `[added]` On current JDKs, expiry is checked by the default TrustManager, `HttpsURLConnection`/`HttpClient` verify hostnames, and raw `SSLSocket` does not unless `setEndpointIdentificationAlgorithm("HTTPS")` is set.
- **Hard-coded keys and keystore passwords:**
  - Hiding a key in a binary is "virtually impossible" (L06 s.27); FunnyMoney T5 is the same lesson via decompilation.
  - A hard-coded key cannot be rotated without a code change (L09 s.24 notes).
  - A keystore bundled by design was triaged *borderline* (L04 P3 s.39).
- **Data at rest:** DB/TDE encryption does not stop SQLi. Encrypt in the application, with the key outside the DB: a file with minimal permissions; an HSM is "not significantly better" (L04 App s.9-10; Lab 9; Exam Q4c).
- **Downgrades:** offer only secure options (RSA ≥ 2048, no "integrity: none"), and never let users bypass certificate warnings. Pin keys for high-value clients (L06 s.24-25; L10 R11). Downgrades (TLS→SSL 3.0 POODLE, NTLM→LM) violate Fail Securely, and legacy compatibility is the usual excuse (L06 s.14).

## Boundaries
- **In scope:**
  - Algorithm, mode, padding, IV/nonce, key-size and KDF choices.
  - Authenticated encryption and verify-before-use.
  - Downgrade via crypto metadata.
  - Signature/MAC trust anchors and replay.
  - CSPRNG use for every security value except session IDs.
  - Key literals in code and key-management design (storage mechanism, purpose separation, rotation).
  - Application-level encryption at rest and hashing of non-password verifiers.
  - TLS in application code: certificate and hostname validation, protocol and cipher configuration, mTLS, cleartext channels opened by code.
  - Home-made and deprecated crypto.
  - Cryptographic inventory and post-quantum migration readiness (CRYPTO-22) `[added]`.
- **AUTHN:**
  - It owns password hashing for login credentials: algorithm, salt, work factor, pepper, plaintext or reversibly encrypted passwords.
  - CRYPTO only covers a password turned into an *encryption or MAC key* (CRYPTO-13) and non-password verifier storage (CRYPTO-19).
  - If no AUTHN module runs in the audit, record weak password hashing under CRYPTO-13 and reference AUTHN.
  - Reset-token lifecycle (expiry, single use) is AUTHN; the randomness of its generator is CRYPTO-03.
- **SESS:**
  - It owns JWT and token signing/verification specifics: `alg` pinning, `none`, algorithm confusion, `kid`/`jku`/`x5c`, HS256 secret strength, `exp`.
  - It also owns session-ID generation and entropy, and cookie flags.
  - CRYPTO-15 covers generic signature/MAC trust; CRYPTO-03 covers the randomness of all other security values.
- **DATA:**
  - Committed credentials, `.env` and CI secrets: DATA-01/04/05.
  - Committed private-key files, keystores and token-signing secrets: DATA-02.
  - Secret provisioning defaults and loose key-file permissions: DATA-03.
  - Secrets in logs: DATA-11. Secrets in client bundles: DATA-14.
  - Data minimization and masking of decrypted data: DATA-08.
  - CRYPTO-04 keeps key/IV literals consumed by crypto code and key material printed by crypto code. Cross-reference DATA-11.
- **WEB / CFG:**
  - HTTPS enforcement for browser/API endpoints (HTTP listener, redirect): WEB-08. HSTS: WEB-11.
  - Deployment-level TLS (server TLS on/off, server-wide protocol versions, proxy configs): CFG-10.
  - Known-vulnerable crypto libraries: CFG-12.
  - Non-crypto deprecated APIs and EOL runtimes: CFG-14.
  - Compiler removal of key-wiping code: CFG-15.
  - CRYPTO-02 keeps code-level TLS and all cipher-suite choices; CRYPTO-21 keeps deprecated *crypto* APIs.
- **ERR:**
  - Generic fail-open exception paths: ERR-01. Error-detail leakage: ERR-02. Non-crypto oracles: ERR-10. Logging content: ERR-04.
  - CRYPTO-06 keeps verify-before-use and fail-closed for MAC, tag, signature and decryption failures. CRYPTO-20 keeps padding/MAC oracles.
- **RACE / FILE / MEM:**
  - Timing-safe comparison of passwords, API keys and plain secrets: RACE-08 (CRYPTO-16 covers MAC/tag/digest comparisons in verification code).
  - Shared `Cipher`/`Mac` objects across threads: RACE-02.
  - Key files created at runtime with loose permissions: FILE-11.
  - Memory-safety bugs in native crypto code: MEM. Unchecked crypto return values that silently skip *verification* belong here (CRYPTO-01/06).
- **Report once:** when two checks fit, record the finding under the owner named above and reference the other check id.
- **Outside the repo:** TLS termination, KMS key policies and HSM configuration outside the repository are `not_verified` unless their configuration is committed. Never assume they are secure.
