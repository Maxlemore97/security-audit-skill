---
language: C# / .NET
aliases: [cs, csx, cshtml, razor, csproj, sln, slnx, props, targets, vb, vbproj, fs, fsproj, config]
frameworks: [ASP.NET Core (MVC, Razor Pages, Minimal APIs, Blazor, SignalR, gRPC), ASP.NET Core Identity, Entity Framework Core, Dapper, ADO.NET, System.Text.Json, Newtonsoft.Json, ASP.NET (.NET Framework, legacy)]
---

# C# / .NET - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

Baseline (late 2026): .NET 10 LTS (Nov 2025) is the supported line. .NET 8 LTS and .NET 9 STS reached end of support in Nov 2026,
so flag them; .NET Framework 4.8.x is legacy (Windows/IIS, `web.config`). EF Core 10; C# 14. VB.NET/F# use the same BCL APIs.
Notation: `dangerous → safe (note)`.

## Conventions & tooling
- Manifests:
  - Solutions: `*.sln`/`*.slnx`; projects: `*.csproj`.
  - Shared build config: `Directory.Build.props`/`.targets`, `Directory.Packages.props` (central package management), `global.json` (SDK pin).
  - `packages.lock.json` (when `RestorePackagesWithLockFile`), `nuget.config`.
- Commands: `dotnet build`, `dotnet test` (xUnit/NUnit/MSTest), `dotnet format --verify-no-changes`. Find test projects by `Microsoft.NET.Test.Sdk` references.
- Layout:
  - `Program.cs` (minimal hosting: services, then the middleware pipeline in order); older apps use `Startup.cs`.
  - `Controllers/`, `Pages/` (Razor Pages), `Views/`, `Components/` (Blazor), `wwwroot/`.
  - Config: `appsettings.json` + `appsettings.{Environment}.json`; `Properties/launchSettings.json` (dev only); `web.config` (IIS/.NET Framework).
- Security config lives in `Program.cs`:
  - `AddAuthentication`/`AddAuthorization` (policies, `FallbackPolicy`), `AddIdentity`, `AddAntiforgery`, `AddCors`, `AddDataProtection`, `AddRateLimiter`.
  - Middleware order (`UseHttpsRedirection`, `UseHsts`, `UseRouting`, `UseCors`, `UseAuthentication`, `UseAuthorization`, `UseAntiforgery`).
  - Plus `[Authorize]` attributes and appsettings sections (`Jwt`, `ConnectionStrings`, `AllowedHosts`).
- Analyzers (offline, part of the SDK):
  - Enable with `<AnalysisLevel>latest-all</AnalysisLevel>` or `<AnalysisMode>All</AnalysisMode>`, then `dotnet build`.
  - SQL / taint: CA2100, CA3001–CA3012.
  - Crypto, randomness, certificates and TLS: CA5350/CA5351, CA5394, CA5359, CA5364/CA5397/CA5398.
  - XML and deserialization: CA3075/CA3076 (XML/XSLT), CA2300–CA2330.
  - ASP.NET: CA5391 (antiforgery), CA5395 (missing verb), CA5382/CA5383/CA5396 (cookies), CA5389 (archive paths), CA5390 (hard-coded key).
- Other SAST: Security Code Scan (unmaintained, still useful if present), Semgrep `p/csharp` (offline: local rules). Use only installed tools; never install.
- Dependency audit: `dotnet list package --vulnerable --include-transitive` (needs NuGet source access), `--deprecated`, `--outdated`. NuGet Audit runs during restore (`NuGetAudit`, `NuGetAuditMode=all`, warnings NU1901–NU1904). Also `osv-scanner scan source -r .`.

## Sources (untrusted input)
- MVC/Razor Pages model binding: `[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromForm]`, `[FromHeader]`, implicit action parameters, `[BindProperty]` (+ `SupportsGet = true`), complex types bound from any source.
- Raw request: `HttpContext.Request.Query|Form|Headers|Cookies|Body|Path|QueryString|RouteValues`, `IFormFile.FileName/ContentType`.
- Minimal APIs: lambda parameters (`app.MapPost("/x", (Dto d, [FromQuery] string q) => ...)`), `HttpRequest`.
- Blazor: `[Parameter]`, `[SupplyParameterFromQuery]`, JS interop return values. SignalR hub method arguments; gRPC messages.
- Other: Azure Functions triggers (`[HttpTrigger]`, `[QueueTrigger]`), message consumers (MassTransit, NServiceBus), `args`, `Environment.GetEnvironmentVariable`, files, DB reads (second order).
- `X-Forwarded-For`/`X-Forwarded-Proto` are processed by `UseForwardedHeaders`; trust them only from `KnownProxies`/known networks.

## Input validation
- DataAnnotations on DTOs: `[Required]`, `[StringLength]`, `[MaxLength]`, `[Range]`, `[RegularExpression]` (must match the whole string), `[EmailAddress]`, or FluentValidation.
- Checking validation results:
  - MVC controllers without `[ApiController]` must check `ModelState.IsValid`; `[ApiController]` returns 400 automatically.
  - Minimal APIs: no validation before .NET 10 → `builder.Services.AddValidation()` (.NET 10) or explicit validators/filters.
- Overposting/mass assignment: binding EF entities directly (`Update(User user)`) → view models/DTOs, `[Bind("Name,Email")]`, `[BindNever]` on `IsAdmin`/`OwnerId`/`Price`, or `TryUpdateModelAsync(entity, "", x => x.Name)`.
- Regex: `new Regex(userPattern)`, or backtracking patterns on input without a timeout (ReDoS) → `RegexOptions.NonBacktracking`, a `matchTimeout`, `Regex.Escape`.
- Canonicalize (`Uri.UnescapeDataString`, `WebUtility.UrlDecode`, `.Normalize(NormalizationForm.FormKC)`) before validating, never after.
- .NET Framework `ValidateRequest`/request validation is not an XSS defense; `[ValidateInput(false)]`/`[AllowHtml]` → review.
- Grep: `ModelState\.IsValid|\[ApiController\]|\[Bind\(|BindNever|TryUpdateModelAsync|\[FromBody\]|new Regex\(|RegexOptions|AllowHtml|ValidateInput\(false\)`

## SQL / NoSQL
- ADO.NET `new SqlCommand("..." + x)` / `$"... {x}"` assigned to `CommandText` → `@param` placeholders + `cmd.Parameters.Add("@id", SqlDbType.Int).Value = id`. Identifiers → allowlist. Prefer `Microsoft.Data.SqlClient` (`System.Data.SqlClient` is deprecated).
- EF Core raw SQL:
  - `FromSqlRaw($"... {x}")`, `FromSqlRaw("..." + x)`, `ExecuteSqlRaw(concat)`, `SqlQueryRaw<T>(concat)` → `FromSql($"... {x}")` / `FromSqlInterpolated`, `ExecuteSql`/`ExecuteSqlInterpolated`, `SqlQuery<T>($"...")` (interpolation becomes `DbParameter`s), or `FromSqlRaw("... {0}", x)` / an explicit `SqlParameter`.
  - Pitfall: building an interpolated string into a `string` variable first and then passing it to a `*Raw` method loses parameterization.
- Dynamic LINQ (`System.Linq.Dynamic.Core` `.Where(userString)`, `.OrderBy(userString)`; CVE-2023-32571 RCE < 1.3.0) and reflection-based `OrderBy` on user column names → allowlist. LINQ-to-Entities with variables is parameterized.
- Dapper `conn.Query<T>("... " + x)` → `conn.Query<T>("... WHERE Id = @Id", new { Id = id })`.
- MongoDB.Driver `BsonDocument.Parse(userJson)` or a `JsonFilterDefinition<T>` built from a user string → `Builders<T>.Filter.Eq(x => x.Name, name)`. Cosmos DB SQL concatenation → `new QueryDefinition("... @p").WithParameter("@p", v)`.
- LDAP: `DirectorySearcher.Filter = "(uid=" + u + ")"` → RFC 4515 escaping. XPath `XPathNavigator.Select(concat)` → precompiled `XPathExpression` with variables (custom `XsltContext`) or strict allowlist.
- Least privilege: the app login is not `sa`/`db_owner`; migrations run with a separate account; `Integrated Security`/managed identity preferred.
- Grep: `SqlCommand\(|CommandText\s*=|FromSqlRaw|ExecuteSqlRaw|SqlQueryRaw|ExecuteSqlCommand|\.Query(Async)?<?[A-Za-z]*>?\(\s*\$?"[^"]*"\s*\+|System\.Linq\.Dynamic|BsonDocument\.Parse|DirectorySearcher`

## OS command execution
- `Process.Start("cmd.exe", "/c " + x)`, `ProcessStartInfo { FileName = "/bin/sh", Arguments = "-c " + x }`, `Arguments = $"... {x}"` → fixed `FileName` + `psi.ArgumentList.Add(arg)` (correct escaping), `UseShellExecute = false`, allowlisted args, `--` before user values.
- `UseShellExecute = true` with a user path/URL (opens files with the associated program) → validate strictly or avoid.
- PowerShell SDK `PowerShell.Create().AddScript(userText)` → `.AddCommand("Get-Item").AddParameter("Path", value)`.
- Grep: `Process\.Start|ProcessStartInfo|Arguments\s*=|UseShellExecute\s*=\s*true|AddScript\(`

## Code evaluation / expression languages / templates (SSTI)
- Runtime code: `CSharpScript.EvaluateAsync|RunAsync(user)`, `CodeDomProvider.CompileAssemblyFromSource`, `Assembly.Load(userBytes)`, `Type.GetType(userString)` + `Activator.CreateInstance` → remove, or allowlist types.
- Templating user input: RazorEngine/RazorLight `CompileRenderStringAsync(key, userTemplate, model)` is RCE → fixed templates.
- Scriban/Fluid/DotLiquid user templates → sandboxed options (no member access to arbitrary .NET types), time/size limits.
- `DataTable.Compute(userExpr)` / `DataColumn.Expression` → avoid with input.
- XSLT: `XslCompiledTransform.Load(..., XsltSettings.TrustedXslt | EnableScript, new XmlUrlResolver())` → `XsltSettings.Default` + `null` resolver; never user-supplied XSLT.
- Grep: `CSharpScript|CompileAssemblyFromSource|Assembly\.Load|Type\.GetType\(|Activator\.CreateInstance|CompileRenderStringAsync|RazorEngine|Template\.Parse|DataTable\(\)\.Compute|XsltSettings|EnableScript`

## Deserialization
- Type-embedding formatters → `System.Text.Json` with concrete DTO types. Polymorphism via `[JsonPolymorphic]`/`[JsonDerivedType]` (closed set) is safe. Dangerous formatters:
  - `BinaryFormatter` (SYSLIB0011; implementation removed in .NET 9, only via the unsupported compat package), `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`.
  - `JavaScriptSerializer(new SimpleTypeResolver())`.
- Newtonsoft.Json `TypeNameHandling.All|Auto|Objects|Arrays` (settings or `[JsonProperty(TypeNameHandling = ...)]`) → `TypeNameHandling.None` (default), or an `ISerializationBinder` with a strict allowlist.
- `XmlSerializer`/`DataContractSerializer` with a type chosen from input (`new XmlSerializer(Type.GetType(userType))`), or a `DataContractResolver`/known types driven by input → fixed types.
- `DataSet`/`DataTable.ReadXml` on untrusted XML → avoid (type-restricted since .NET 5, still risky). MessagePack `TypelessContractlessStandardResolver` → `MessagePackSecurity.UntrustedData` + concrete types. YamlDotNet with tag mappings to arbitrary types → plain DTOs.
- ASP.NET (.NET Framework) ViewState: `enableViewStateMac="false"`, leaked or hard-coded `<machineKey>` → RCE → auto-generated/protected keys, MAC on.
- Grep: `BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SimpleTypeResolver|TypeNameHandling|SerializationBinder|new XmlSerializer\(\s*Type\.GetType|ReadXml\(|Typeless|machineKey|enableViewStateMac`

## XML parsing (XXE)
- .NET Core/5+ `XmlReader.Create` defaults are safe (`DtdProcessing.Prohibit`, no resolver). Dangerous: `XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() }` → keep `Prohibit`/`Ignore` and `XmlResolver = null`; set `MaxCharactersFromEntities` and `MaxCharactersInDocument`.
- .NET Framework (< 4.5.2 especially): `XmlDocument.Load/LoadXml` and `XmlTextReader` resolve entities by default → `XmlResolver = null` or `XmlReader.Create(stream, hardenedSettings)`. Also applies to `XPathDocument`, `XmlSerializer.Deserialize(stream)` and `DataSet.ReadXml`.
- `XslCompiledTransform` with `TrustedXslt`/a resolver → `XsltSettings.Default`, `null` resolver.
- SAML/WS-* libraries → current versions; signature validation must be enforced.
- Grep: `XmlDocument|XmlTextReader|XmlReaderSettings|DtdProcessing\.Parse|XmlUrlResolver|XmlResolver\s*=|XPathDocument|XslCompiledTransform|LoadXml`

## Output encoding / XSS
- Razor `@x` HTML-encodes. Raw output:
  - `@Html.Raw(x)`, `new HtmlString(x)`, `(MarkupString)x` (Blazor), `TagBuilder.InnerHtml.AppendHtml(x)`, a custom `IHtmlContent` wrapping user strings → plain `@x`.
  - Rich text → `Ganss.Xss.HtmlSanitizer` (`new HtmlSanitizer().Sanitize(html)`).
- Script context: `<script>var v = '@Model.X';</script>` or `'@Html.Raw(...)'` → `var v = @Json.Serialize(Model.X);` (System.Text.Json escapes `<`, `>`, `&`, `'`). Never use `JavaScriptEncoder.UnsafeRelaxedJsonEscaping` for JSON embedded in HTML.
- URL attributes: Razor does not block `href="@userUrl"` with `javascript:` → scheme allowlist (`Uri.TryCreate` + `https`).
- Manual encoding: `HtmlEncoder.Default.Encode`, `JavaScriptEncoder.Default.Encode`, `UrlEncoder.Default.Encode` (System.Text.Encodings.Web).
- HTML from code: `Content(userHtml, "text/html")`, `Results.Content(x, "text/html")`, `Response.WriteAsync(userInput)` with an HTML content type → encode, or return JSON.
- .NET Framework: Web Forms `<%= x %>` → `<%: x %>`; `Response.Write(Request["x"])` → `HttpUtility.HtmlEncode`.
- Open redirect: `Redirect(returnUrl)`, `Results.Redirect(param)` → `LocalRedirect(returnUrl)` / `Url.IsLocalUrl(returnUrl)` / `Results.LocalRedirect`.
- Grep: `Html\.Raw|HtmlString\(|MarkupString|AppendHtml|UnsafeRelaxedJsonEscaping|Content\([^)]*text/html|Response\.Write|<%=|[^l]Redirect\(|returnUrl`

## Files & paths (traversal, upload)
- `Path.Combine(root, userName)` drops `root` when the input is absolute and allows `..` → `var full = Path.GetFullPath(Path.Combine(root, name)); if (!full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.Ordinal)) reject;` (OrdinalIgnoreCase on Windows).
- `PhysicalFile(userPath)` / `File(System.IO.File.OpenRead(userPath), ...)` → `PhysicalFileProvider(root)` + `GetFileInfo(name)`, or ID-to-file mapping.
- Uploads:
  - `IFormFile.FileName` used as the storage name → `Path.GetRandomFileName()` + allowlisted extension; detect type by signature, not `ContentType`.
  - Limits: `[RequestSizeLimit]`, `FormOptions.MultipartBodyLengthLimit` (128 MB default), Kestrel `MaxRequestBodySize` (~30 MB default).
  - Store outside `wwwroot`; `UseStaticFiles` with `ServeUnknownFileTypes = true` → keep it off.
- Archives: `ZipFile.ExtractToDirectory` validates paths on .NET Core+; manual `entry.ExtractToFile(Path.Combine(dest, entry.FullName))` → Zip Slip check (CA5389); cap total size and entry count.
- Grep: `Path\.Combine|PhysicalFile|File\.(Open|Read|Write|Delete|Copy)|FileStream\(|IFormFile|\.FileName|ExtractToFile|ZipArchive|ServeUnknownFileTypes`

## Outbound requests (SSRF)
- User-controlled URLs in `HttpClient.GetAsync|SendAsync`, `WebRequest.Create`, `WebClient` (obsolete), `RestSharp`, `Flurl`:
  - Allowlist scheme + host.
  - Validate resolved IPs in `SocketsHttpHandler.ConnectCallback` (block loopback/private/link-local/`169.254.169.254`, IPv6 ULA/mapped).
  - `AllowAutoRedirect = false`, timeouts.
- An absolute URI passed to `GetAsync` overrides `IHttpClientFactory` `BaseAddress` → build URIs from validated segments (`Uri.EscapeDataString`).
- Implicit fetchers: XML resolvers (`XmlUrlResolver`), HTML-to-PDF libraries, image loaders.
- Grep: `HttpClient|GetAsync\(|SendAsync\(|WebRequest\.Create|WebClient|RestClient|AllowAutoRedirect|ConnectCallback|BaseAddress`

## Cryptography & randomness
- `new Random()`, `Random.Shared`, `Guid.NewGuid()` as a secret token → `RandomNumberGenerator.GetBytes(32)`, `GetInt32`, `GetHexString`/`GetString` (.NET 8+).
- Weak primitives → `SHA256`/`SHA512` (`SHA256.HashData`), `AesGcm(key, tagSizeInBytes: 16)` with a 12-byte random nonce per message, `ChaCha20Poly1305`. Flag:
  - `MD5`, `SHA1` (for security), `DES`, `TripleDES`, `RC2`, `RijndaelManaged` (SYSLIB0022).
  - `Aes` with `CipherMode.ECB`, CBC without HMAC, static/zero IV.
- App-level protection of tokens/cookies/temporary secrets → Data Protection (`IDataProtector.Protect`, `ITimeLimitedDataProtector`), not hand-rolled AES.
- RSA `RSAEncryptionPadding.Pkcs1` for encryption → `OaepSHA256`. Signatures: `RSASignaturePadding.Pss`, ECDsa P-256+, Ed25519 (via libraries). Key size ≥ 2048 (CA5385).
- MAC/hash comparison with `==`/`SequenceEqual` → `CryptographicOperations.FixedTimeEquals`.
- Password-derived keys: `new Rfc2898DeriveBytes(pw, salt)` (SHA1, 1000 iterations) → `Rfc2898DeriveBytes.Pbkdf2(pw, salt, 600_000, HashAlgorithmName.SHA256, 32)`. Hard-coded keys/IVs (CA5390) → Key Vault/KMS.
- TLS:
  - Disabled validation → default validation; pin a specific CA/thumbprint only where required. Patterns:
    - `ServerCertificateCustomValidationCallback = (_, _, _, _) => true` and `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`.
    - `ServicePointManager.ServerCertificateValidationCallback` returning true.
    - `RemoteCertificateValidationCallback` ignoring `SslPolicyErrors`.
  - `SecurityProtocolType.Ssl3|Tls|Tls11`, `SslProtocols.Tls|Tls11` → `SslProtocols.None` (OS default) / TLS 1.2+.
  - Revocation: `CheckCertificateRevocationList`/`X509RevocationMode` where required.
- Grep: `new Random\(|Random\.Shared|MD5|SHA1|\bDES\b|TripleDES|RC2|Rijndael|CipherMode\.ECB|RSAEncryptionPadding\.Pkcs1|new Rfc2898DeriveBytes|ServerCertificateCustomValidationCallback|DangerousAcceptAny|ServerCertificateValidationCallback|SecurityProtocolType|SslProtocols\.(Ssl|Tls\b|Tls11)|SequenceEqual`

## Password hashing
- `SHA256.HashData(Encoding.UTF8.GetBytes(pw))`, MD5, unsalted or fast hashes, `==` comparison → ASP.NET Core Identity `PasswordHasher<TUser>` (V3: PBKDF2-HMAC-SHA512, 100k iterations on .NET 7+), BCrypt.Net-Next `BCrypt.HashPassword(pw, 12)` + `BCrypt.Verify`, Argon2 (`Konscious.Security.Cryptography.Argon2`, `Isopoh.Cryptography.Argon2`), or `Rfc2898DeriveBytes.Pbkdf2` (≥ 600k, SHA256).
- Identity config:
  - `PasswordHasherOptions.CompatibilityMode = IdentityV2` (SHA1, 1000 iterations) or a low `IterationCount` → V3 defaults.
  - `IdentityOptions.Password` (length ≥ 12), `Lockout` (`MaxFailedAccessAttempts`, `DefaultLockoutTimeSpan`).
  - `PasswordSignInAsync(..., lockoutOnFailure: false)` is the template default → `true`, plus `AddRateLimiter` on login.
- Password change/reset: Identity `ChangePasswordAsync` (requires the current password), `GeneratePasswordResetTokenAsync` (DataProtector-based, time-limited).
- Grep: `PasswordHasher|CompatibilityMode|IterationCount|HashPassword|lockoutOnFailure|PasswordSignInAsync|SHA256\.(HashData|Create)\(.*[Pp]assword|Pbkdf2`

## Sessions, cookies & tokens (JWT)
- Cookie auth (`AddCookie`/Identity `ConfigureApplicationCookie`):
  - Required: `Cookie.HttpOnly = true`, `Cookie.SecurePolicy = CookieSecurePolicy.Always`, `Cookie.SameSite = SameSiteMode.Lax|Strict`.
  - Reasonable `ExpireTimeSpan` + `SlidingExpiration`.
  - Stolen tickets stay valid until expiry → `SecurityStampValidator` (`ValidationInterval`) or server-side `ITicketStore` for revocation.
- `CookiePolicyOptions` (`MinimumSameSitePolicy`, `Secure = CookieSecurePolicy.Always`, `HttpOnly = HttpOnlyPolicy.Always`) + `app.UseCookiePolicy()`. `Response.Cookies.Append(n, v)` defaults to `HttpOnly = false` → pass `new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax }`.
- `ISession` (`AddSession`) is not authentication. Never authenticate by storing a user ID in session without regenerating (fixation) → use the auth handlers; `SignOutAsync` on logout.
- JwtBearer `TokenValidationParameters`:
  - Must validate: `ValidateIssuer = true`, `ValidateAudience = true`, `ValidateLifetime = true`, `ValidateIssuerSigningKey = true`, `RequireSignedTokens = true`, `ValidAlgorithms = ["RS256"]`; small `ClockSkew` (default 5 min).
  - Dangerous: any of them set to `false`; `SignatureValidator = (t, p) => new JsonWebToken(t)` (skips the signature); `RequireHttpsMetadata = false` in prod.
  - `IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("literal"))` → ≥ 256-bit key from Key Vault/config secrets, or asymmetric keys via `Authority` metadata.
- `JwtSecurityTokenHandler.ReadJwtToken`/`JsonWebTokenHandler.ReadJsonWebToken` (parse only, no validation) used for authz → `ValidateTokenAsync`.
- Data Protection keys (cookies, antiforgery, Identity tokens) → persist + protect them (`PersistKeysToAzureBlobStorage`/`PersistKeysToFileSystem` + `ProtectKeysWithAzureKeyVault`/`ProtectKeysWithCertificate`), consistent `SetApplicationName` across instances. Ephemeral container keys break logins and lose protection; unprotected key files leak them.
- Grep: `AddCookie|ConfigureApplicationCookie|SecurePolicy|SameSite|HttpOnly\s*=\s*false|Cookies\.Append|TokenValidationParameters|Validate(Issuer|Audience|Lifetime|IssuerSigningKey)\s*=\s*false|RequireSignedTokens|SignatureValidator|RequireHttpsMetadata\s*=\s*false|SymmetricSecurityKey|ReadJwtToken|AddDataProtection`

## Authentication & access control mechanisms
- Middleware order: `UseRouting` → `UseCors` → `UseAuthentication` → `UseAuthorization` → endpoints (`MapControllers`, `MapRazorPages`). Authorization placed after endpoint mapping, or missing, means no enforcement.
- Deny by default:
  - `AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build())`, or `.RequireAuthorization()` on `MapControllers()`/`MapGroup(...)`.
  - Razor Pages: `AuthorizeFolder("/")` conventions.
- Attributes:
  - Controllers/actions without `[Authorize]` (when there is no fallback policy) → add them.
  - `[AllowAnonymous]` overrides every `[Authorize]` and the fallback → audit each one.
  - Role strings vs policies: prefer `[Authorize(Policy = "...")]` with `AddPolicy`.
- Minimal APIs: endpoints need `.RequireAuthorization("Policy")` unless a fallback policy exists; `.AllowAnonymous()` → audit.
- Resource-based / object-level (IDOR): `_db.Orders.Find(id)` + update/delete → `IAuthorizationService.AuthorizeAsync(User, order, "OwnerPolicy")` with an `AuthorizationHandler<TReq, Order>`, or a scoped query `Where(o => o.Id == id && o.OwnerId == userId)`. Take `userId` from `User.FindFirstValue(ClaimTypes.NameIdentifier)`, never from the request.
- Public controller methods are actions → helpers need `[NonAction]` or `private`. Blazor `AuthorizeView`/`[Authorize]` on components is UI; Blazor WASM code is public → enforce in the API.
- Identity: `RequireConfirmedAccount`, lockout on, 2FA/passkeys where available. Rate limiting middleware (`AddRateLimiter` + `[EnableRateLimiting]`) on login/reset.
- Grep: `UseAuthentication|UseAuthorization|FallbackPolicy|RequireAuthorization|\[Authorize|\[AllowAnonymous\]|AllowAnonymous\(\)|AuthorizeAsync|AuthorizationHandler|FindAsync\(|Find\(id|ClaimTypes\.NameIdentifier`

## CSRF / CORS / security headers
- MVC antiforgery:
  - POST/PUT/DELETE actions without antiforgery validation → global `AutoValidateAntiforgeryTokenAttribute` filter or `[ValidateAntiForgeryToken]`; flag `[IgnoreAntiforgeryToken]`.
  - Razor Pages validate automatically. The form tag helper (`<form method="post">`) emits the token; raw HTML forms or `asp-antiforgery="false"` do not.
- Minimal APIs (.NET 8+): `AddAntiforgery()` + `app.UseAntiforgery()`; form-binding endpoints validate automatically; flag `.DisableAntiforgery()`.
- Cookie-authenticated APIs/SPAs need antiforgery too (`IAntiforgery` + header, e.g. `X-XSRF-TOKEN`). Bearer-token APIs don't.
- Verbs: state-changing `[HttpGet]` actions, or actions without a verb attribute (accept all verbs, CA5395) → explicit `[HttpPost]`/`[HttpDelete]`.
- CORS:
  - `policy.AllowAnyOrigin()` (public data only).
  - `SetIsOriginAllowed(_ => true).AllowCredentials()` reflects every origin.
  - `SetIsOriginAllowedToAllowWildcardSubdomains` with broad patterns.
  - Safe: `WithOrigins("https://app.example.com")` + minimal `WithMethods`/`WithHeaders`, applied via `UseCors` before auth or per endpoint `[EnableCors("policy")]`.
- Headers:
  - `UseHttpsRedirection` + `UseHsts()` (skipped in Development).
  - No built-in CSP/nosniff/frame headers → custom middleware or `NetEscapades.AspNetCore.SecurityHeaders`. Antiforgery adds `X-Frame-Options: SAMEORIGIN` unless `SuppressXFrameOptionsHeader`.
  - Kestrel `AddServerHeader = false`.
  - `ForwardedHeadersOptions` with `KnownProxies`/`KnownNetworks` cleared trusts any client-sent `X-Forwarded-*` → restrict.
- Grep: `IgnoreAntiforgeryToken|ValidateAntiForgeryToken|AutoValidateAntiforgery|DisableAntiforgery|UseAntiforgery|asp-antiforgery|\[HttpGet[^\]]*\]\s*public[^(]*(Delete|Remove|Update)|AllowAnyOrigin|SetIsOriginAllowed|AllowCredentials|WithOrigins|UseHsts|KnownProxies|KnownNetworks`

## Error handling & logging
- `app.UseDeveloperExceptionPage()` outside `if (app.Environment.IsDevelopment())`, or `ASPNETCORE_ENVIRONMENT=Development` in prod → `UseExceptionHandler("/Error")` / `AddProblemDetails()` + `IExceptionHandler` with generic messages.
- Leaking details:
  - `return BadRequest(ex.Message)`, `Problem(detail: ex.ToString())`, `ProblemDetails` carrying stack traces.
  - Blazor `CircuitOptions.DetailedErrors = true`.
  - .NET Framework `<customErrors mode="Off"/>` → `RemoteOnly`/`On`; `<compilation debug="true">`.
  - Remedy: generic message + `traceId`.
- EF Core `EnableSensitiveDataLogging()`/`EnableDetailedErrors()` in prod (logs parameter values) → dev only.
- Fail-open: `catch { return true; }` in authorization handlers, swallowed `SecurityTokenException` → deny on error.
- Log injection/structured logging: `_logger.LogInformation($"User {input}")` → message templates `LogInformation("User {User}", input)` (structured; still neutralize CR/LF for text sinks); `[LoggerMessage]` source-generated logging.
- Never log passwords, tokens, `Authorization` headers or connection strings; `Microsoft.AspNetCore.HttpLogging` with `RequestHeaders` including `Authorization`/`Cookie` → redact.
- Grep: `UseDeveloperExceptionPage|IsDevelopment|ex\.Message|ex\.ToString\(\)|StackTrace|DetailedErrors|customErrors|EnableSensitiveDataLogging|Log(Information|Warning|Error|Debug)\(\$"|catch\s*(\([^)]*\))?\s*\{\s*return true`

## Secrets & configuration
- Secrets in committed config → dev: `dotnet user-secrets`; prod: env vars, Azure Key Vault (`AddAzureKeyVault`), AWS/GCP secret managers, managed identity. Typical leaks:
  - `appsettings*.json` with `ConnectionStrings` passwords, `Jwt:Key`, API keys, SMTP creds.
  - `launchSettings.json` env values; `web.config` `<connectionStrings>`/`<appSettings>` with plaintext secrets, a hard-coded `<machineKey>`.
- SQL connection strings: `User Id=sa`, `Encrypt=False`, `TrustServerCertificate=True` → least-privilege login, `Encrypt=True` (default since Microsoft.Data.SqlClient 4.0) with a valid certificate.
- `AllowedHosts: "*"` → explicit hosts (host header attacks, e.g. password reset links built from `Request.Host`).
- Exposed dev tools: `app.UseSwagger()`/`UseSwaggerUI()`/`MapOpenApi()` outside Development; detailed health checks (`HealthCheckOptions.ResponseWriter` with exceptions) → restrict.
- Grep: `"ConnectionStrings"|Password=|Pwd=|User Id=sa|TrustServerCertificate=True|Encrypt=False|"(Key|Secret|ApiKey|Token)"\s*:\s*"[^"]{6,}"|machineKey|AllowedHosts"\s*:\s*"\*"|UseSwagger|MapOpenApi`

## Concurrency
- Per-request state in singletons (`AddSingleton<T>` with mutable fields; a scoped `DbContext` captured in a singleton = captive dependency) → scoped services, immutable singletons.
- `DbContext` is not thread-safe (parallel `await`s on one context, `Task.WhenAll` over the same context) → one context per operation (`IDbContextFactory`).
- Static mutable fields, or `Dictionary` shared across requests → `ConcurrentDictionary`, locks. `lock` cannot span `await` → `SemaphoreSlim`. Avoid `async void` (crashes and lost exceptions).
- DB check-then-act (balance/stock/coupon checks then `SaveChanges`) → transactions (`BeginTransactionAsync(IsolationLevel.Serializable)`), optimistic concurrency (`[Timestamp]` rowversion / `[ConcurrencyCheck]`), atomic `ExecuteUpdateAsync(s => s.SetProperty(a => a.Balance, a => a.Balance - x))` with a `Where(a => a.Balance >= x)` guard, unique indexes.
- `HttpContext` used in background work (`Task.Run`, `IHttpContextAccessor` after the request ends) → copy the needed values first.
- File TOCTOU (`File.Exists` then write) → `FileMode.CreateNew`.

## Memory safety / native interop
- Managed code is memory-safe; risk sits in:
  - `unsafe` blocks (`<AllowUnsafeBlocks>true`), pointers, `fixed`.
  - `stackalloc` with user-controlled sizes (stack overflow) → bound the size or use `ArrayPool`.
  - `Marshal.Copy`/`AllocHGlobal`/`PtrToStructure`, `Unsafe.As`/`Unsafe.Add`, `MemoryMarshal.CreateSpan`/`GetReference`.
  - P/Invoke (`[DllImport]`/`[LibraryImport]`) with caller-supplied buffer lengths; `IntPtr` handles instead of `SafeHandle`.
- `ArrayPool<T>.Shared.Rent` buffers carrying secrets → `Return(buffer, clearArray: true)`; `CryptographicOperations.ZeroMemory` for key material. `SecureString` is not a protection (not recommended).
- Integer overflow in size/price calculations → `checked` arithmetic, `decimal` for money.
- DoS limits: Kestrel `MaxRequestBodySize`, `FormOptions` limits, `JsonSerializerOptions.MaxDepth` (default 64), `XmlReaderSettings.MaxCharactersInDocument`, image library bombs (ImageSharp/SkiaSharp CVEs).
- Grep: `unsafe|AllowUnsafeBlocks|stackalloc|Marshal\.|Unsafe\.|MemoryMarshal|DllImport|LibraryImport|IntPtr|ArrayPool|SecureString`

## Dependency & build security
- Commands: `dotnet list package --vulnerable --include-transitive`. Escalate NuGet Audit warnings with `<WarningsAsErrors>NU1903;NU1904</WarningsAsErrors>`; flag `NuGetAudit=false` or `NoWarn` for NU190x.
- Pinning: `packages.lock.json` + `dotnet restore --locked-mode`; Central Package Management. Flag floating versions (`1.*`, `*-*`) in `PackageReference`.
- Sources:
  - Several feeds in `nuget.config` without `<packageSourceMapping>` (dependency confusion) → source mapping.
  - `http://` feeds (error NU1302 since the .NET 9 SDK unless `allowInsecureConnections`) → https.
  - Signature validation: `signatureValidationMode=require` + `trustedSigners` where feasible.
- Build-time code: package `build/*.targets`/`.props`, `Directory.Build.*` and MSBuild `Exec` tasks run during build → review; source generators/analyzers from untrusted packages run in the compiler.
- Versions to flag:
  - Out-of-support runtimes (.NET Core ≤ 3.1, .NET 5/6/7, and .NET 8/9 after Nov 2026).
  - `System.Linq.Dynamic.Core` < 1.3.0; old `Newtonsoft.Json` (< 13.0.1 DoS); `System.Text.Encodings.Web` / `System.Drawing.Common` with CVEs.
  - `Microsoft.IdentityModel.*`/`System.IdentityModel.Tokens.Jwt` with known validation CVEs.
- CI and images: `dotnet publish` output containing `appsettings.Development.json` or secrets; containers running as root (`USER app` in .NET 8+ images).
