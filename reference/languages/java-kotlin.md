---
language: Java & Kotlin (JVM)
aliases: [java, kt, kts, jsp, jspx, tag, jsf, xhtml, pom.xml, build.gradle, build.gradle.kts, settings.gradle, settings.gradle.kts]
frameworks: [Spring Boot, Spring MVC, Spring WebFlux, Spring Security, Spring Data JPA, Thymeleaf, Jakarta EE (Servlets, JSP, JAX-RS, Faces), Hibernate, Quarkus, Micronaut, Jackson, JCA/JSSE]
---

# Java & Kotlin (JVM) - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

Baseline (late 2026): Java 17/21/25 LTS; Spring Boot 3.5 / 4.x (Spring Framework 7, Spring Security 7, Jackson 3 under
`tools.jackson.*`); Jakarta EE 10/11 (`jakarta.*`; `javax.*` means Boot 2 / Java EE 8 = legacy); Hibernate 6/7; Kotlin 2.x.
Notation: `dangerous → safe (note)`. Kotlin uses the same APIs; string templates `"...$x"` count as concatenation.

## Conventions & tooling
- Maven (`pom.xml`): `./mvnw -q test` (or `mvn -q test`); `mvn -q verify` also runs integration tests and configured plugins. Multi-module: `<modules>`.
- Gradle (`build.gradle(.kts)`, `settings.gradle(.kts)`): `./gradlew test`; `./gradlew check` also runs linters. Use the wrappers. Check `distributionUrl` (https) and `distributionSha256Sum` in `gradle/wrapper/gradle-wrapper.properties` and `.mvn/wrapper/maven-wrapper.properties`.
- Layout: `src/main/{java,kotlin}`, `src/main/resources/{application*.properties|yml, templates/, static/}`, `src/test/...`; WAR apps keep `src/main/webapp/WEB-INF/{web.xml, jsp/}`.
- Security config lives in:
  - Spring Security: `@EnableWebSecurity` classes with `SecurityFilterChain` beans (grep `SecurityFilterChain|HttpSecurity|EnableMethodSecurity|WebSecurityCustomizer`).
  - Spring Boot properties: `application-{profile}.properties|yml`, with the active profile in `spring.profiles.active`.
  - Jakarta EE: `WEB-INF/web.xml` (`<security-constraint>`, `<session-config>`, `<error-page>`) and `META-INF/persistence.xml`.
  - Quarkus: `application.properties` (`quarkus.http.auth.*`). Micronaut: `application.yml` (`micronaut.security.*`).
  - Filters and global handlers: `OncePerRequestFilter`, `@WebFilter`, `@ControllerAdvice`.
- Entry points: `@(Rest)?Controller|@(Get|Post|Put|Patch|Delete|Request)Mapping|@Path\(|@WebServlet|extends HttpServlet|RouterFunction|@MessageMapping|@KafkaListener|@RabbitListener|@JmsListener|@Scheduled`.
- SAST: use only tools already installed or configured; never install one.
  - SpotBugs + FindSecBugs: `mvn -q spotbugs:check` or `./gradlew spotbugsMain`, when the plugin and `findsecbugs-plugin` are configured.
  - Semgrep: `semgrep scan --config p/java --config p/kotlin` needs registry access. Offline, use local rule files.
  - Also Detekt (Kotlin), PMD, Error Prone.
- Dependency audit: OWASP dependency-check (`mvn org.owasp:dependency-check-maven:check`, `./gradlew dependencyCheckAnalyze`; needs NVD data, offline only with a mirrored DB), `osv-scanner scan source -r .`. Trees: `mvn -q dependency:tree`, `./gradlew dependencies --configuration runtimeClasspath`.
- Kotlin + Spring: classes must be `open`. Use `kotlin("plugin.spring")` (allopen); otherwise AOP-based security and transactions silently skip final methods. JPA entities need `plugin.jpa`.

## Sources (untrusted input)
- Spring MVC/WebFlux:
  - Parameters: `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `@MatrixVariable`, `@RequestPart`.
  - `@ModelAttribute` binds every matching parameter to setters.
  - Uploads: `MultipartFile.getOriginalFilename()` and `getContentType()`.
  - WebFlux objects: `ServerRequest`, `ServerWebExchange`. Also GraphQL `@Argument` and STOMP `@MessageMapping` payloads.
- Servlet/JSP:
  - `HttpServletRequest.getParameter|getParameterMap|getHeader|getCookies|getQueryString|getRequestURI|getPathInfo|getInputStream|getPart`.
  - JSP `${param.x}`, `${header.x}`.
- JAX-RS (Jakarta REST, Quarkus, RESTEasy): `@QueryParam`, `@PathParam`, `@FormParam`, `@HeaderParam`, `@CookieParam`, `@BeanParam`, entity parameters. Micronaut: `@QueryValue`, `@Body`.
- Messaging/async: `@KafkaListener`, `@RabbitListener`, `@JmsListener`, `@SqsListener`, Spring Cloud Stream `Consumer<T>` beans, JMS `ObjectMessage`, RMI/JMX.
- Other inputs:
  - Uploaded files and archives; `System.getenv`, `args`; DB and cache values (second order).
  - Unverified JWT claims.
  - `X-Forwarded-*` headers. Trust them only via `server.forward-headers-strategy` behind a known proxy.

## Input validation
- Missing validation → Jakarta Bean Validation on DTOs: `@NotNull/@NotBlank`, `@Size`, `@Pattern`, `@Min/@Max`, `@Digits`, `@Email`, `@Positive`. Requires `spring-boot-starter-validation`; without it the annotations are inert.
- `@RequestBody`/`@ModelAttribute` without `@Valid`/`@Validated` → add `@Valid`. A `BindingResult` parameter suppresses the 400, so the handler must check `bindingResult.hasErrors()`.
- Constraints on `@PathVariable`/`@RequestParam`: Spring 6.1+ validates them natively (`HandlerMethodValidationException`). Older versions need class-level `@Validated`, otherwise they are silently ignored.
- `@Pattern` without `@NotNull`: `@Pattern` and `@Size` accept `null`. `@Pattern` and `String.matches()` match the whole string, but `Pattern.matcher(s).find()` is partial → `matches()` or anchors `^...$`.
- Kotlin: an annotation on a data-class constructor parameter targets the parameter only → `@field:NotBlank`, `@field:Pattern(...)`; nested objects need `@field:Valid`.
- Mass assignment: binding a JPA `@Entity` directly (id, owner, role, price become settable) → input DTOs, `@InitBinder` with `binder.setAllowedFields(...)`, Jackson `@JsonProperty(access = READ_ONLY)` or `@JsonIgnore`.
- Validate-then-decode: `URLDecoder.decode`, `StringEscapeUtils.unescape*`, Base64, or a decoding JPA `AttributeConverter` applied after validation → decode first (or not at all), then validate. Normalize with `Normalizer.normalize(s, Form.NFKC)` before allowlist checks.
- `Pattern.compile(userInput)` or nested quantifiers like `(a+)+` (ReDoS) → `Pattern.quote`, length limits, possessive quantifiers.
- Security-relevant values (price, owner, role, user id) must come from the DB or `SecurityContext`, never from request fields.
- Grep: `@RequestBody|@ModelAttribute|BindingResult|@Pattern|setAllowedFields|URLDecoder\.decode`. On each `@RequestBody`/`@ModelAttribute` hit, confirm `@Valid` sits next to it.

## SQL / NoSQL
- JDBC `Statement.executeQuery("..." + x)` / `createStatement()` → `PreparedStatement` with `?` and `setString/setInt`. Identifiers and `ORDER BY` cannot be bound → allowlist map.
- `JdbcTemplate.query|queryForObject|update|execute(sql + x)` → `query(sql, rowMapper, args...)`, `NamedParameterJdbcTemplate` (`:name`), or `JdbcClient.sql("... :id").param("id", id)`. For LIKE, bind `"%" + term + "%"` as the value.
- JPA/Hibernate query strings built with `+`, `String.format`, `.formatted()` or Kotlin templates → named params `:name` + `setParameter`, Criteria API, Spring Data derived queries, or `@Query("... :p")` with `@Param`. Affected APIs:
  - `em.createQuery(concat)`, `em.createNativeQuery(concat)`.
  - Hibernate `session.createQuery|createNativeQuery|createSQLQuery(concat)`.
  - `Restrictions.sqlRestriction(concat)`.
- Spring Data:
  - In `@Query(nativeQuery = true)`, SpEL `:#{#x}` is bound (fine); string-building inside SpEL is not.
  - `Sort.by(prop)` is checked against entity properties, but `JpaSort.unsafe(userInput)` is not → allowlist sort keys.
- MyBatis `${param}` (raw substitution) → `#{param}`.
- jOOQ plain-SQL APIs with concatenation (`DSL.field(String)`, `DSL.condition(String)`, `DSL.query(sql)`) → typed DSL or `{0}` bind placeholders.
- R2DBC `DatabaseClient.sql(concat)` → `.bind("name", v)`. Exposed `exec("...$x")` → DSL.
- MongoDB: `new BasicQuery(jsonConcat)`, `Document.parse(concat)`, `$where` → `Criteria.where("f").is(x)`, `Filters.eq`. Bind `String`/typed values only, never a `Map`/`Document` taken from JSON (operator injection).
- Other query languages:
  - LDAP filter concatenation `"(uid=" + u + ")"` → `LdapEncoder.filterEncode`, Spring LDAP `LdapQueryBuilder`, or `search(base, "(uid={0})", new Object[]{u}, ...)`.
  - XPath concatenation → `XPathVariableResolver`.
- Least privilege: the runtime DB user has no DDL rights, and `spring.jpa.hibernate.ddl-auto` is `validate|none` in prod. Flag `spring.datasource.username=root|sa|postgres`.
- Grep: `(createQuery|createNativeQuery|createSQLQuery|executeQuery|executeUpdate|execute|query|queryForObject|update)\s*\(\s*("[^"]*"\s*\+|[a-zA-Z_]+\s*\+|String\.format)|\$\{|JpaSort\.unsafe|sqlRestriction`

## OS command execution
- `Runtime.getRuntime().exec(String)` (deprecated since 18) and `new ProcessBuilder("sh"|"bash"|"cmd.exe", "-c"|"/c", cmd)` → `new ProcessBuilder(List.of("/usr/bin/tool", "--", arg))`: fixed executable, allowlisted args, `--` against option injection, no shell.
- Commons Exec `CommandLine.parse(concat)` → `new CommandLine(exe).addArgument(arg, false)`. Kotlin `ProcessBuilder(cmd.split(" "))` → explicit list.
- `pb.environment().put(k, userValue)` (`PATH`, `LD_PRELOAD`) and `pb.directory(userDir)` → fixed values.
- Prefer libraries over shelling out (JGit, ImageIO/Thumbnailator, `java.util.zip`).
- Grep: `Runtime\.getRuntime\(\)\.exec|new ProcessBuilder|ProcessBuilder\(|CommandLine\.parse|"(sh|bash|cmd(\.exe)?)"\s*,\s*"(-c|/c)"`

## Code evaluation / expression languages / templates (SSTI)
- SpEL: `new SpelExpressionParser().parseExpression(userInput)` evaluated with `StandardEvaluationContext` → never parse input. If unavoidable, use `SimpleEvaluationContext.forReadOnlyDataBinding().build()`. Constant SpEL in `@Value`/`@PreAuthorize` is fine.
- EL/OGNL/MVEL/JEXL with user input → no evaluation of input; use parameters:
  - `ELProcessor.eval`, `ExpressionFactory.createValueExpression(ctx, user, ...)`, `Ognl.getValue`, `MVEL.eval`, JEXL `createExpression`.
  - Bean Validation `buildConstraintViolationWithTemplate(userValue)` (EL injection via messages).
- Scripting: `ScriptEngineManager().getEngineByName("js"|"groovy"|"kotlin").eval(user)`, `GroovyShell.evaluate`, GraalJS `Context.eval` with `allowAllAccess(true)` → remove, or run a sandboxed context with no host access.
- Thymeleaf view name built from input (`return "pages/" + lang;`) or `__${userInput}__` preprocessing → expression execution. Fix: fixed view names, `@ResponseBody`, or an allowlist; keep Thymeleaf ≥3.1.
- FreeMarker `new Template("t", new StringReader(userInput), cfg)` → never compile user templates. Set `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER` and keep `?api` disabled.
- Velocity `Velocity.evaluate(..., userInput)`, Pebble, JMustache with user templates → fixed templates.
- Reflection and JNDI: `Class.forName(user)`, `Method.invoke` by user-chosen name, `InitialContext.lookup(user)` (JNDI injection) → allowlist. log4j-core < 2.17.1 → upgrade.
- Commons Text `StringSubstitutor.createInterpolator().replace(user)` (Text4Shell, < 1.10.0) → upgrade and do not interpolate input.
- Grep: `parseExpression|StandardEvaluationContext|ELProcessor|createValueExpression|Ognl\.|MVEL\.|ScriptEngine|GroovyShell|__\$\{|new Template\(|Velocity\.evaluate|InitialContext\(\)\.lookup|Class\.forName|createInterpolator`

## Deserialization
- `ObjectInputStream.readObject()`/`readUnshared()` on untrusted bytes (HTTP body, cookies, caches, JMS `ObjectMessage.getObject()`, RMI/JMX) → JSON into DTOs. If unavoidable, apply an `ObjectInputFilter` allowlist (`ObjectInputFilter.Config.createFilter("com.example.dto.*;!*")`) or the global `jdk.serialFilter`.
- `SerializationUtils.deserialize` (Spring, Commons Lang) and `XMLDecoder.readObject` (arbitrary method calls) → never on untrusted data.
- Jackson polymorphic typing → `@JsonTypeInfo(use = Id.NAME)` + `@JsonSubTypes`, or `BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.")`. Jackson 3 keeps default typing opt-in. Flag:
  - `enableDefaultTyping()`, `activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ...)`.
  - `@JsonTypeInfo(use = Id.CLASS|Id.MINIMAL_CLASS)` on `Object`/`Serializable`/broad base types.
- Raised `StreamReadConstraints` limits → keep the defaults (DoS).
- SnakeYAML `new Yaml().load(input)` (< 2.0 builds arbitrary types) → `new Yaml(new SafeConstructor(new LoaderOptions()))`, or 2.x (rejects global tags by default).
- XStream `fromXML` → ≥ 1.4.18 with `allowTypes(...)`. Kryo `setRegistrationRequired(false)` → `true`. Avoid Hessian/Burlap and Fastjson `autoType`.
- Gadget libraries on the classpath raise impact (commons-collections 3.x < 3.2.2, Groovy, older Spring). `kotlinx.serialization` closed polymorphism is fine.
- Grep: `ObjectInputStream|readObject\(|readUnshared|XMLDecoder|SerializationUtils\.deserialize|enableDefaultTyping|activateDefaultTyping|Id\.CLASS|Id\.MINIMAL_CLASS|new Yaml\(|XStream|setRegistrationRequired\(false\)`

## XML parsing (XXE)
- `DocumentBuilderFactory.newInstance()` with defaults → `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`.
  - If DTDs are needed: `external-general-entities`/`external-parameter-entities`/`load-external-dtd` false, `setXIncludeAware(false)`, `setExpandEntityReferences(false)`, `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` set to `""`.
- Same hardening for `SAXParserFactory`, `XMLReader`, dom4j `SAXReader`, JDOM2 `SAXBuilder`, `SchemaFactory`/`Validator`, and XPath evaluated over raw input.
- `XMLInputFactory` (StAX) → `setProperty(XMLInputFactory.SUPPORT_DTD, false)` and `IS_SUPPORTING_EXTERNAL_ENTITIES` false.
- `TransformerFactory` → `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_STYLESHEET` set to `""`, plus `FEATURE_SECURE_PROCESSING`. User-supplied XSLT is code execution (Xalan extensions) → never.
- JAXB `Unmarshaller.unmarshal(InputStream|File)` → unmarshal from a hardened `XMLStreamReader`/`SAXSource`. Spring `Jaxb2Marshaller` keeps `processExternalEntities=false`. Keep SAML/SOAP stacks patched.
- Grep: `DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXReader|SAXBuilder|XMLReader|Unmarshaller|disallow-doctype-decl`

## Output encoding / XSS
- Thymeleaf:
  - `th:utext`, `[(${...})]` → `th:text`, `[[${...}]]`.
  - Inside `<script th:inline="javascript">` use `[[${x}]]` (JS-escaped), never `[(${x})]`.
  - User URLs in `th:href`/`th:src` → allow only `https:` or relative (block `javascript:`).
  - Don't route event-handler output through `th:attr` (≥3.0.12 restricts `th:on*`).
- JSP:
  - `<%= x %>` and EL `${x}` in template text (NOT escaped) → `<c:out value="${x}"/>` or `${fn:escapeXml(x)}`.
  - Flag `<c:out escapeXml="false">` and Faces `<h:outputText escape="false">`.
- HTML built in code (servlets, `@ResponseBody String`, `response.getWriter().print(request.getParameter(...))`) → a template engine, or OWASP Java Encoder `Encode.forHtml|forHtmlAttribute|forJavaScript|forUriComponent|forCssString`. Set the correct `Content-Type` (`produces = APPLICATION_JSON_VALUE`).
- FreeMarker escapes only with the HTML output format (`.ftlh`, Boot default) → flag `?no_esc`, `<#noautoesc>`, plain `.ftl`.
- Other engines: Velocity has no auto-escape → `$esc.html(x)`. JMustache `{{{x}}}`/`{{&x}}` and kotlinx.html `unsafe { +x }` are raw output.
- Rich user HTML → OWASP Java HTML Sanitizer (`Sanitizers.FORMATTING.and(Sanitizers.LINKS)`) or `Jsoup.clean(html, Safelist.basic())`; never regex blacklists.
- Encode data from every external source (DB, files, imports, admin tools, third-party APIs), not only request parameters (stored XSS).
- Open redirect: `"redirect:" + param`, `response.sendRedirect(param)` → relative-path allowlist or ID mapping.
- Grep: `th:utext|\[\(\$\{|<%=|escapeXml="false"|escape="false"|\?no_esc|noautoesc|getWriter\(\)\.(print|write)|sendRedirect\(|"redirect:"\s*\+`

## Files & paths (traversal, upload)
- `new File(base, name)`, `Paths.get(base, name)`, `base.resolve(name)` with input → `Path p = base.resolve(name).normalize(); if (!p.startsWith(base)) reject;`. Use `toRealPath()` on both paths against symlinks.
- Uploads:
  - `getOriginalFilename()` as the storage name → server-generated name (`UUID` + allowlisted extension).
  - Detect type by content (Apache Tika), not by `getContentType()`.
  - Limits: `spring.servlet.multipart.max-file-size` and `max-request-size`.
  - Store outside `static/`/webroot; serve with `Content-Disposition: attachment` + `nosniff`.
- Archives: `ZipInputStream`/`ZipFile` entry names joined to the target (Zip Slip) → normalize + `startsWith(target)`; cap entry count and total size (zip bombs).
- `ResourceLoader.getResource(user)`, `new UrlResource(user)`, `new ClassPathResource(user)` → prefix/scheme allowlist (`file:`/`http:`/`jar:` enable LFI/SSRF).
- `request.getRequestDispatcher(userPath).forward()` can expose `WEB-INF` → fixed paths.
- Download filename from input → `ContentDisposition.attachment().filename(name, UTF_8).build()`.
- `addResourceLocations("file:/")` (broad static roots) → narrow. `File.createTempFile` → `Files.createTempFile` (owner-only on POSIX).
- Grep: `new File\(|Paths\.get\(|Path\.of\(|\.resolve\(|getOriginalFilename|ZipEntry|getNextEntry|UrlResource|getResource\(|getRequestDispatcher`

## Outbound requests (SSRF)
- User-controlled URL/host in any client (`URL.openConnection()/openStream()`, `RestTemplate`, `RestClient`, `WebClient`, `java.net.http.HttpClient`, OkHttp, Apache HttpClient, Feign `@FeignClient(url=...)`, `Jsoup.connect`, `ImageIO.read(URL)`):
  - Allowlist exact scheme+host.
  - Resolve the host and reject loopback/private/link-local addresses (`isLoopbackAddress|isSiteLocalAddress|isLinkLocalAddress|isAnyLocalAddress`, IPv6 ULA, `169.254.169.254`), then connect to the vetted IP (DNS rebinding).
  - Disable redirects (`HttpClient.Redirect.NEVER`, `setInstanceFollowRedirects(false)`) and set timeouts.
- `new URL(String)` (deprecated in Java 20; `URL.equals` does DNS) → `URI.create(u)` + validation, then `toURL()`. Beware parser differentials between URI and URL host extraction.
- Restrict schemes (`file:`, `jar:`, `ftp:`). HTML-to-PDF renderers and XML external entities also fetch URLs.
- Grep: `openConnection|openStream|RestTemplate|RestClient|WebClient|HttpClient|OkHttpClient|HttpGet|Jsoup\.connect|ImageIO\.read\(.*URL|new URL\(`

## Cryptography & randomness
- Randomness: `java.util.Random`, `Math.random()`, `ThreadLocalRandom`, `kotlin.random.Random` or `RandomStringUtils.random*` for tokens/IDs/IVs → `new SecureRandom()`. `SecureRandom.getInstance("SHA1PRNG")` + `setSeed(constant)` before first use is deterministic.
- Ciphers: `Cipher.getInstance("AES")` (= `AES/ECB/PKCS5Padding`), any `/ECB/`, `DES`, `DESede`, `RC4`/`ARCFOUR`, `Blowfish`, `RC2` → `AES/GCM/NoPadding` with a fresh 12-byte `SecureRandom` IV and `GCMParameterSpec(128, iv)` (or `ChaCha20-Poly1305`). Call `updateAAD(header)` before the data and finish with `doFinal`.
- `AES/CBC/PKCS5Padding` or `AES/CTR/NoPadding` without a MAC → AEAD, or encrypt-then-MAC (`HmacSHA256` over IV + ciphertext).
- Static/zero/reused IV (`new IvParameterSpec(new byte[16])`, or reusing a Cipher with the same key+IV after `doFinal`) → random IV per message, stored with the ciphertext.
- RSA: `"RSA"` / `RSA/ECB/PKCS1Padding` for encryption → `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` with `OAEPParameterSpec` (or `OAEPPadding`). Bulk data → hybrid (wrap an AES key). Signatures: `SHA256withRSA`, `RSASSA-PSS`, `SHA256withECDSA`, `Ed25519` (not `SHA1withRSA`/`MD5withRSA`).
- Keys: RSA ≥ 2048 (3072 long-term), EC ≥ P-256, AES 128/256 via `KeyGenerator`. Literal keys (`new SecretKeySpec("...".getBytes(), "AES")`) → keystore/KMS. Password-derived keys → `PBKDF2WithHmacSHA256`, random salt, ≥ 600k iterations.
- Hashing and comparison: `MessageDigest.getInstance("MD5"|"SHA-1"|"SHA1")` for integrity/signatures → `SHA-256`/`SHA3-256`. Comparing MACs/tokens with `Arrays.equals`/`equals` → `MessageDigest.isEqual`.
- Misuse-resistant options: Google Tink (`Aead`) or Spring `Encryptors.stronger(...)` (AES-GCM). `Encryptors.queryableText` is deterministic.
- JSSE/TLS: trust-all or no-op verifiers → default trust managers or a pinned/custom truststore. Flag:
  - Empty `checkServerTrusted` in an `X509TrustManager`; a `HostnameVerifier` returning `true`; `setDefaultHostnameVerifier`.
  - Apache `NoopHostnameVerifier`, `TrustAllStrategy`, `TrustSelfSignedStrategy`.
  - OkHttp `hostnameVerifier { _, _ -> true }`, Netty `InsecureTrustManagerFactory`.
- `SSLContext.getInstance("SSL"|"TLSv1"|"TLSv1.1")` → `"TLS"`/`"TLSv1.3"`. Raw `SSLSocket`/`SSLEngine` do not verify hostnames → `params.setEndpointIdentificationAlgorithm("HTTPS")`.
- Revocation checking is off by default (`PKIXRevocationChecker`); never re-enable algorithms in `jdk.tls.disabledAlgorithms`. Boot: `server.ssl.enabled-protocols=TLSv1.3,TLSv1.2`, SSL bundles `spring.ssl.bundle.*`.
- Grep: `new Random\(|Math\.random|ThreadLocalRandom|SHA1PRNG|getInstance\("(AES|DES|DESede|RC4|Blowfish)"|/ECB/|PKCS1Padding|"MD5"|"SHA-?1"|IvParameterSpec\(new byte|SecretKeySpec\("|X509TrustManager|HostnameVerifier|NoopHostnameVerifier|TrustAll|getInstance\("(SSL|TLSv1(\.1)?)"`

## Password hashing
- `MessageDigest` (MD5/SHA-*) of passwords, unsalted or single-round hashes, `String.equals` comparison → `PasswordEncoder.encode/matches`.
- Weak Spring Security encoders → `PasswordEncoderFactories.createDelegatingPasswordEncoder()` (bcrypt, `{id}` prefix, `upgradeEncoding`), `new BCryptPasswordEncoder(12)`, or `Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()` / `Pbkdf2...` / `SCrypt...`. Weak ones:
  - `NoOpPasswordEncoder`, `{noop}`, `User.withDefaultPasswordEncoder()` (demo only).
  - `StandardPasswordEncoder`, `MessageDigestPasswordEncoder`, `LdapShaPasswordEncoder`, `Md4PasswordEncoder`.
- Low cost such as `new BCryptPasswordEncoder(4..9)` → ≥ 10 (default 10, prefer 12).
- bcrypt uses only 72 bytes. Spring Security ≥ 6.3.8 / 6.4.4 rejects longer input (CVE-2025-22228) → bound password length, or use Argon2.
- Define one `@Bean PasswordEncoder` and use it for registration and password change (verify the old password first). Jakarta Security: `Pbkdf2PasswordHash`. Standalone: `at.favre.lib:bcrypt`, BouncyCastle `Argon2BytesGenerator`.
- Policy: length ≥ 12 (8 with MFA), compromised-password check (`CompromisedPasswordChecker`, Spring Security 6.3+).
- Grep: `NoOpPasswordEncoder|\{noop\}|withDefaultPasswordEncoder|StandardPasswordEncoder|MessageDigestPasswordEncoder|Md4PasswordEncoder|BCryptPasswordEncoder\(\s*[0-9]\s*\)|MessageDigest\.getInstance`

## Sessions, cookies & tokens (JWT)
- Boot session properties: `server.servlet.session.cookie.http-only=true` (default), `.secure=true` (HTTPS-only apps), `.same-site=lax|strict`, `server.servlet.session.timeout` (default 30m → shorter), `server.servlet.session.tracking-modes=cookie` (no `;jsessionid=` URLs). `web.xml`: `<cookie-config>`, `<tracking-mode>COOKIE`.
- Session fixation: Spring Security rotates the ID on login (`changeSessionId`) → flag `sessionFixation(f -> f.none())`. Custom login code (`session.setAttribute("user", ...)`, manual `SecurityContextHolder` set) → `request.changeSessionId()` + persist the context via `SecurityContextRepository`.
- Logout must be POST and invalidate the session (`logout(l -> l.invalidateHttpSession(true).deleteCookies("JSESSIONID"))`). A GET `logoutRequestMatcher` is CSRF-able.
- Manual `new Cookie(name, token)` without flags → `ResponseCookie.from(n, v).httpOnly(true).secure(true).sameSite("Lax").path("/")`.
- Persistent auth cookies (`setMaxAge`) in sensitive apps → session cookies. A hard-coded remember-me `key` → secret config; prefer `PersistentTokenBasedRememberMeServices`.
- JJWT 0.12+: `Jwts.parser().verifyWith(key).build().parseSignedClaims(jwt)`. Flag:
  - `parseUnsecuredClaims`, `parse(jwt)` without type checks, legacy `parseClaimsJwt`, `.unsecured()`.
  - Catching `JwtException` and continuing as authenticated.
  - Tokens built without `expiration(...)`.
  - `Keys.hmacShaKeyFor("short literal".getBytes())` → ≥ 256-bit random key from a secret store.
- Auth0 java-jwt `JWT.decode(t)` (no verification) → `JWT.require(Algorithm.HMAC256(k)).withIssuer(..).withAudience(..).build().verify(t)`.
- Nimbus: `SignedJWT.parse(t)` without `verify(...)`, or accepting `JWSAlgorithm.NONE` → `DefaultJWTProcessor` with `JWSVerificationKeySelector` that fixes the algorithm.
- Prefer a Spring Resource Server:
  - `oauth2ResourceServer(o -> o.jwt(withDefaults()))` with `spring.security.oauth2.resourceserver.jwt.issuer-uri|jwk-set-uri|audiences`.
  - Custom `NimbusJwtDecoder` must keep timestamp + issuer (+ audience) validators (`JwtValidators.createDefaultWithIssuer`).
- Stateless APIs: `sessionCreationPolicy(STATELESS)`. Load roles server-side or keep tokens short-lived (revocation). Claims are only Base64, so no secrets in them.
- Grep: `sessionFixation|changeSessionId|tracking-modes|new Cookie\(|setHttpOnly\(false\)|same-site|parseUnsecured|parseClaimsJwt|JWT\.decode|SignedJWT\.parse|hmacShaKeyFor|NimbusJwtDecoder|JWSAlgorithm\.NONE`

## Authentication & access control mechanisms
- Spring Security 6/7 accepts only the lambda DSL. Removed or deprecated: `WebSecurityConfigurerAdapter`, `antMatchers`/`mvcMatchers`, `authorizeRequests`, `.and()`.
- Expected config: `authorizeHttpRequests(a -> a.requestMatchers(..).hasRole(..) ... .anyRequest().denyAll()|authenticated())`. Flag:
  - `anyRequest().permitAll()` or a missing catch-all.
  - A broad matcher before a specific one (first match wins).
  - `/admin/*` (one segment) where `/admin/**` was meant.
  - `hasAuthority("X")` vs `hasRole("X")` (`ROLE_` prefix mismatch).
  - `requestMatchers(HttpMethod.GET, ...)` leaving other verbs open.
- `web.ignoring()` (`WebSecurityCustomizer`) skips the whole chain (no auth, no headers) → `permitAll()`.
- Several `SecurityFilterChain`s (`securityMatcher` + `@Order`) → check which chain catches each path.
- `dispatcherTypeMatchers(FORWARD, ERROR).permitAll()` + controllers that `forward:` to protected paths → protected targets become reachable.
- Method security:
  - `@PreAuthorize`/`@PostAuthorize`/`@PreFilter` need `@EnableMethodSecurity` (legacy `@EnableGlobalMethodSecurity(prePostEnabled=true)`).
  - `@Secured` needs `securedEnabled = true`; `@RolesAllowed` needs `jsr250Enabled = true`. Otherwise they are silently ignored.
  - Not intercepted: self-invocation (`this.op()`), `private`/`final` methods (Kotlin final by default).
- Object level (IDOR/BOLA): `repo.findById(pathId)` then `delete`/`save`/return → scope to the caller. Take identity only from `@AuthenticationPrincipal`/`SecurityContextHolder`. Options:
  - `findByIdAndOwner(id, auth.getName())`.
  - `@PreAuthorize("@authz.canEdit(#id, authentication)")`.
  - `@PostAuthorize("returnObject.owner == authentication.name")`.
- UI hiding (`sec:authorize`, `th:if`) is not access control.
- Alternate paths: a wrapper endpoint validates, but the framework endpoint (`loginProcessingUrl`) is still reachable → block or validate there too.
- Login: `formLogin` (POST) over `httpBasic` for browsers; generic failure messages. No built-in throttling → per-username limit checked before password verification (`AuthenticationFailureBadCredentialsEvent` listener, Bucket4j), non-blocking (no `Thread.sleep`), bounded memory.
- Passkeys (`webAuthn`) and one-time-token login are available in 6.4+.
- Jakarta EE:
  - `<security-constraint>` with `<http-method>` protects only the listed verbs (verb tampering) → omit them or add `<deny-uncovered-http-methods/>`.
  - Annotations: `@RolesAllowed`, `@PermitAll`, `@DenyAll`, `@ServletSecurity`.
- Quarkus: `quarkus.http.auth.permission.*`, `@Authenticated`, `quarkus.security.jaxrs.deny-unannotated-endpoints=true`. Micronaut: `@Secured(SecurityRule.IS_AUTHENTICATED)`, `intercept-url-map`; flag `IS_ANONYMOUS`.
- Grep: `permitAll|anyRequest\(\)|web\.ignoring|requestMatchers|hasAuthority|EnableMethodSecurity|PreAuthorize|@Secured|RolesAllowed|findById\(|httpBasic|securityMatcher`

## CSRF / CORS / security headers
- `csrf(c -> c.disable())`, `csrf(AbstractHttpConfigurer::disable)` or `ignoringRequestMatchers("/**")` together with session/cookie/`httpBasic`/`formLogin` auth → keep CSRF enabled (default). Disabling is acceptable only for stateless bearer-header APIs.
- Forms: Thymeleaf `th:action="@{...}"` with `method="post"` auto-inserts `_csrf`; plain `action="..."` does not. JSP uses `<sec:csrfInput/>`.
- SPAs with cookie sessions → `CookieCsrfTokenRepository.withHttpOnlyFalse()` + a SPA request handler (see Spring docs).
- State-changing `@GetMapping`, or `@RequestMapping` without `method` → POST/PUT/DELETE. CSRF tokens and SameSite=Lax do not protect GET.
- CORS → exact origins (scheme+host+port), minimal methods/headers, scoped paths, configured via `http.cors(...)` so preflights work. Flag:
  - `setAllowedOrigins(List.of("*"))`.
  - `setAllowedOriginPatterns(List.of("*"))` + `setAllowCredentials(true)` (reflects any origin).
  - `@CrossOrigin` without `origins` (allows all).
  - `allowedOrigins("*")` in `addCorsMappings`.
- Headers: Spring Security defaults send `nosniff`, `X-Frame-Options: DENY`, HSTS (HTTPS), `Cache-Control: no-store` and `X-XSS-Protection: 0`.
  - `headers(h -> h.disable())` or `frameOptions(f -> f.disable())` (often for the H2 console) → `sameOrigin()`.
  - Add a CSP: `headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives("default-src 'self'; frame-ancestors 'none'")))`.
- HTTPS: `redirectToHttps(withDefaults())` (6.5+; older `requiresChannel(...).requiresSecure()`).
- Grep: `csrf\(.*disable|AbstractHttpConfigurer::disable|ignoringRequestMatchers|@GetMapping\(.*(delete|remove|update|save)|setAllowedOrigins|setAllowedOriginPatterns|setAllowCredentials\(true\)|@CrossOrigin|allowedOrigins\("\*"\)|headers\(.*disable|frameOptions`

## Error handling & logging
- `server.error.include-stacktrace=always|on_param`, `include-message=always`, `include-exception=true`, `include-binding-errors=always` (Boot 4 uses the `spring.web.error.*` names; same rule) → defaults (never/false), plus generic `templates/error.html` and `error/{404,500}.html`.
- Handlers returning `ex.getMessage()`/`ex.toString()` (`@ExceptionHandler`, `ProblemDetail.forStatusAndDetail(.., ex.getMessage())`), or `e.printStackTrace(response.getWriter())` → generic message + correlation ID.
- APIs need a catch-all `@ExceptionHandler(Exception.class)`, and `AuthenticationEntryPoint`/`AccessDeniedHandler` for 401/403.
- Fail-open: `catch (Exception e) { return true; }` in auth/signature checks, or a swallowed `JwtException` after which the chain continues authenticated → deny on error. Catch `JwtException | IllegalArgumentException`.
- Log injection: `log.info("login " + user)` → `log.info("login {}", user)` + CR/LF neutralization (Logback `%replace(%msg){'[\r\n]','_'}` or a JSON encoder).
- Secrets in logs → `@ToString.Exclude`, custom `toString`:
  - passwords, tokens or PANs in log calls;
  - `toString()` from Lombok `@Data`/`@ToString` or a Kotlin `data class`;
  - `spring.jpa.show-sql` + `org.hibernate.orm.jdbc.bind=TRACE`, which logs bound values;
  - Spring Security `TRACE` logging in prod.
- Log authentication success/failure and access denials (`AuthenticationEventPublisher`, `AuthorizationEventPublisher`).
- Grep: `include-stacktrace|include-message|include-exception|printStackTrace|getMessage\(\)|catch\s*\([^)]*\)\s*\{\s*(return true|\})|log\.(info|warn|error|debug)\(".*"\s*\+|show-sql`

## Secrets & configuration
- Hard-coded secrets → env vars, `spring.config.import=vault://|configtree:`, cloud secret managers. Patterns: `static final String (PASSWORD|SECRET|KEY|TOKEN)`, Kotlin `const val`, `SecretKeySpec("`, keystore passwords in code.
- Committed `application*.properties|yml` with `spring.datasource.password`, `jwt.secret`, `server.ssl.key-store-password`, `client-secret` → externalize. Also flag `@Value("${jwt.secret:changeme}")` fallback defaults and committed `*.jks|*.p12|*.keystore`.
- Actuator: `management.endpoints.web.exposure.include=*` (`env`, `heapdump`, `threaddump`, `configprops`, `loggers`, `jolokia`, `gateway`, `shutdown`) → expose only `health,info`, secure `/actuator/**`, consider a separate `management.server.port`. `management.endpoint.env.show-values=ALWAYS` → `NEVER`.
- Dev features left on in prod:
  - `spring-boot-devtools` not scoped `optional`/`developmentOnly`.
  - `spring.h2.console.enabled=true`, `debug=true`, `ddl-auto=create|update`.
  - Public `springdoc.*` (Swagger UI); committed `spring.profiles.active=dev`.
  - `server.forward-headers-strategy` set without a trusted proxy.
- DB TLS: `useSSL=false`, `sslmode=disable`, `trustServerCertificate=true` → verified TLS. Jakarta EE: missing `<transport-guarantee>CONFIDENTIAL`, default admin credentials in `server.xml`/`standalone.xml`.
- Grep: `password\s*[=:]|secret\s*[=:]|exposure\.include|show-values|h2\.console|ddl-auto|devtools|key-store-password|\$\{[^}:]+:[^}]+\}`

## Concurrency
- Mutable instance fields with request/user data in singleton beans (`@Controller`/`@Service`/`@Component` default scope) or servlets → locals, immutable state, or request scope.
- Shared non-thread-safe objects (`SimpleDateFormat`, `HashMap`, `ArrayList`, static `Cipher`/`Mac`/`MessageDigest`) → `DateTimeFormatter`, `ConcurrentHashMap`, per-call instances.
- DB check-then-act (balance/stock/coupon checks, `existsBy...` followed by `save`) → `@Transactional` + `@Lock(PESSIMISTIC_WRITE)`, `@Version`, atomic `UPDATE ... WHERE balance >= :x`, unique constraints. `@Transactional` is ignored on self-invocation and private/final methods.
- `SecurityContextHolder` is ThreadLocal, so `@Async`, executors, `CompletableFuture` and coroutines lose identity → `DelegatingSecurityContextAsyncTaskExecutor`. Avoid `MODE_INHERITABLETHREADLOCAL` with thread pools (stale identity). WebFlux uses `ReactiveSecurityContextHolder`.
- File TOCTOU (`Files.exists` then write) → `StandardOpenOption.CREATE_NEW` / atomic move. Double submits → idempotency keys.
- In-memory security state (login throttling maps) → bounded, synchronized, and per-instance aware in clusters.

## Memory safety / native interop
- The JVM bounds-checks memory. Native risk sits in:
  - JNI `native` methods; `System.load(path)` with a user path = code execution.
  - JNA `Native.load`.
  - FFM (`java.lang.foreign`: `Linker`, `MemorySegment.reinterpret`) → `--enable-native-access` only for vetted modules.
  - `sun.misc.Unsafe` memory access (deprecated for removal), `ByteBuffer.allocateDirect` with untrusted sizes.
- Resource exhaustion → size limits:
  - `new byte[userLen]`, `readAllBytes()` on unbounded streams, `GZIPInputStream` without caps;
  - image decoders (decompression bombs); huge `BigDecimal` exponents; regex backtracking.
- Integer overflow in sizes or money → `Math.addExact`/`multiplyExact`, `BigDecimal` for money.
- Kotlin/Native `cinterop` and GraalVM native-image C code → review with the C/C++ guidance in `_generic.md`.

## Dependency & build security
- Versions to flag:
  - log4j-core < 2.17.1; Spring Framework < 5.3.18 (Spring4Shell).
  - Boot 2.x and old 3.x lines (OSS EOL).
  - snakeyaml < 2.0; xstream < 1.4.18; commons-text 1.5–1.9; commons-collections 3.2.1.
  - Outdated embedded Tomcat/Jetty/Undertow (pinned outside the Boot BOM).
- Dynamic versions (Gradle `+`, `1.+`, `latest.release`; Maven ranges `[1.0,)`, `LATEST`/`RELEASE`; `-SNAPSHOT` in releases) → fixed versions, BOM/`platform()`, Gradle lockfiles (`dependencyLocking`, `gradle.lockfile`).
- Repositories → https, `content { includeGroup(..) }` filters, `gradle/verification-metadata.xml`, wrapper checksum validation. Flag:
  - `http://` URLs (Maven ≥ 3.8.1 blocks them by default), `allowInsecureProtocol = true`;
  - `mavenLocal()` in CI, `jcenter()`;
  - a private repository ordered before Central (dependency confusion).
- Build logic runs code (`build.gradle.kts`, `buildSrc`, `exec-maven-plugin`, `antrun`) → review downloads and `curl | sh`. Use CycloneDX SBOMs and `maven-enforcer-plugin` (`requireUpperBoundDeps`) if configured.
- FindSecBugs patterns useful for triage: `SQL_INJECTION_*`, `COMMAND_INJECTION`, `PATH_TRAVERSAL_IN`, `XXE_*`, `OBJECT_DESERIALIZATION`, `SPEL_INJECTION`, `PREDICTABLE_RANDOM`, `ECB_MODE`, `CIPHER_INTEGRITY`, `WEAK_TRUST_MANAGER`, `WEAK_HOSTNAME_VERIFIER`, `HARD_CODE_PASSWORD`, `SPRING_CSRF_PROTECTION_DISABLED`, `CRLF_INJECTION_LOGS`.

## Course notes (SWS1)
SWS1 used Java/Spring Boot + Thymeleaf + Spring Security (Marketplace app, JWT REST API, JCA/JSSE labs). Apply these as the minimum expectations:
- SQLi:
  - Use prepared statements (`jdbcTemplate.query(sql, mapper, "%" + d + "%")` with `?`) or JPQL named params (`LIKE CONCAT('%', :description, '%')`, `@Param`), or `CrudRepository` derived queries.
  - Avoid `EntityManager`/native queries built from strings.
  - Never concatenate, even an `int` parameter: today a "security bug", later a vulnerability.
- XSS: always `th:text`, never `th:utext`. Output encoding is mandatory whatever input validation does, and covers data from the DB, imports and admin tools.
- Input validation:
  - Use allowlist Bean Validation on DTO/model fields: `@Pattern(regexp = "^[a-zA-Z']{2,32}$")`, `@Size`, null-safe custom `ConstraintValidator`s (e.g. Luhn).
  - Pair `@NotNull` with `@Pattern`; use `@Valid` + `bindingResult.hasErrors()`, and class-level `@Validated` for path/param constraints.
  - Decode before validating (URL-decoding converter bypass).
- Passwords: a `@Bean PasswordEncoder` returning `new BCryptPasswordEncoder()`, wired into `DaoAuthenticationProvider` + `UserDetailsService`. Password change requires the current password.
- Access control:
  - `authorizeHttpRequests` with specific-before-general rules and `.anyRequest().denyAll()`.
  - `@EnableMethodSecurity` + `@PreAuthorize("hasRole('SALES')")` for defense in depth.
  - Ownership checks (`#userId == authentication.principal.id`, owner vs `SecurityContextHolder` name → `AccessDeniedException`). Hiding buttons is not access control.
- CSRF and login:
  - Keep Spring's synchronizer token (`_csrf` via `th:action`) plus `server.servlet.session.cookie.same-site=lax`.
  - No state change via GET; login/logout via POST.
  - CSRF may be disabled only in the stateless JWT REST API.
  - Throttle login per username (e.g. 3 failures → 60 s block), non-blocking.
- Sessions: Spring Security rotates the session ID at login (fixation); custom login code must do it itself. Cookies are `HttpOnly`, `Secure`, `SameSite`, without expiry, with a ~10m timeout, invalidated on logout.
- Errors: remove the `include-stacktrace|message|exception` dev settings and add a generic `error.html`. Catch `DataAccessException`. REST: `@RestControllerAdvice` with a catch-all and 400/401/403 mapping.
- Least privilege and TLS: the DB user gets only the needed per-table GRANTs, no DDL. HTTPS only (`server.ssl.enabled-protocols=TLSv1.3`, `redirectToHttps`).
- JCA:
  - Use `AES/GCM/NoPadding` with a fresh `SecureRandom` IV per encryption, or CBC/CTR + MAC (encrypt-then-MAC). Never ECB or bare `"AES"`.
  - Never reuse an IV or keystream (watch Cipher reuse after `doFinal`), and always finish with `doFinal`.
  - `RSA/ECB/OAEPPadding` for encryption, hybrid encryption for bulk data, RSA ≥ 2048.
  - `SecureRandom`, never `java.util.Random`; no MD5/SHA-1/RC4/DES; no hard-coded keys or keystore passwords.
- JSSE: defaults are TLS 1.2/1.3 with strong suites. A raw `SSLSocket` does NOT verify the hostname → `setEndpointIdentificationAlgorithm("HTTPS")` or check the peer certificate; check validity/revocation explicitly when needed.
- JWT filter: `OncePerRequestFilter` before `UsernamePasswordAuthenticationFilter`; verifies signature + `exp` (`verifyWith(key).parseSignedClaims`), loads the role from the DB per request, fails closed (request stays unauthenticated).
  - Key not hard-coded; `SessionCreationPolicy.STATELESS`; token in `Authorization: Bearer`, not cookies; DTOs/`@JsonIgnore` against data exposure and mass assignment.
- CORS: `setAllowedOrigins(List.of("https://<spa-origin>"))` instead of `*`, with only the needed methods/headers.
