---
id: FILE
title: Files, Paths, Uploads & Server-Side Requests
version: 1.1
applies_when: The code reads, writes, lists, includes, extracts or serves files whose path is influenced by external data, accepts file uploads, creates temp files, or makes outbound network requests (URL fetchers, webhooks, image/PDF converters, XML resolvers) whose target can be influenced by external data.
course_refs: L03 K1 path traversal (s8, s9), K4 TOCTOU/temp files (s14); L04 P1 s.51-52 (file-name whitelist, least privilege), P1 s.55 (XXE remote URL), P3 s.9-15 (file names as object identifiers), App s.13-16 (Tomcat examples, misconfiguration); L06 Least Privilege (S06-15/16), DiD internal endpoints; L08 v06 encoding attack (decode-then-validate); L10 R9/R10 (no direct OS/file access, minimal file rights); Lab 1.1; Lab 2 attacks 1, 4, 5, 6, 7; Lab 3.4-3.5; Lab 4.6; Lab 5.5, 5.6; Lab 8 Ch2 (infra), Ch3, Ch5; Exam Q2d, Q3
standards: OWASP A01:2025 Broken Access Control, which now includes SSRF (A01:2021; A10:2021 SSRF); OWASP ASVS 5.0 V5 File Handling, V1.5.3, V13.2, V13.4.7, V15.2.5 (4.0 V12); OWASP SSRF Prevention, File Upload and Server-Side Document and Media Rendering Cheat Sheets; CWE-22; CWE-23; CWE-36; CWE-73; CWE-98; CWE-180; CWE-250; CWE-377; CWE-434; CWE-400; CWE-548; CWE-611; CWE-918
---

# Files, Paths, Uploads & Server-Side Requests

## Mindset
The course files path traversal under Kingdom 1, Input Validation and Representation (L03/s9). Data
received from a client becomes part of a filesystem path without being validated, so an attacker
reaches "arbitrary files on the target computer" with the rights of the running process. Lab 2 shows
the classic chain. A filename concatenated onto `files/`, plus a server running as root, let an
attacker overwrite `/etc/shadow`. Least privilege removed the *capability*, not the *vulnerability*.
Because "the same data can be encoded (represented) in different ways" (L03/s8), the order matters:
decode first, validate afterwards, and ideally do not decode at all (Lab 2 attack 7; L08 v06).

Uploads extend the problem. The client controls the name, the declared type, the content and the
size, and Lab 8 Ch5 turned an unfiltered upload `name` field into a JSP web shell. SSRF is the
network analogue: the server is made to request resources the attacker cannot reach directly. It
appeared twice in the labs, once via XXE (Lab 3.5) and once via a URL fetch (Lab 5.5). It becomes
critical when internal services trust network position.

Think like an attacker. There are several ways to the same goal, so check every handler (read *and*
write, every decode site) rather than one representative.

## Hunting method
1. **Inventory sinks.** Use `reference/languages/<lang>.md` § "Files & paths (traversal, upload)" and
   § "Outbound requests (SSRF)". Grep for:
   - filesystem APIs (open/read/write/delete/rename/list/stat/serve/download/include/require/render-by-name);
   - upload handlers (multipart parsing, chunked uploaders);
   - archive extraction and temp-file APIs;
   - outbound HTTP/URL clients and URL-capable file APIs;
   - static-file/web-root configuration and directory-listing switches.

   Also read the deployment files: `Dockerfile`, `docker-compose*`, k8s manifests, systemd units,
   start scripts and the README run instructions.
2. **Trace each path or URL argument back to its sources.** Sources include query/path params,
   headers, cookies (including encoded/Base64 values, Lab 1.1), JSON fields and *all* multipart
   fields (filename **and** extra fields such as PLUpload `name`, Lab 8 Ch5). Also trace second-order
   sources: stored filenames, stored webhook URLs, archive entry names, URLs embedded in uploaded
   HTML/SVG/XML.
3. **Write down every transformation in order.** Decode (URL/Base64/Unicode), normalize, join,
   canonicalize, validate. Flag validate-before-decode, double decoding, and validation done on a
   different string than the one the sink receives.
4. **Evaluate the defences in layers.** First an indirect reference or allowlist, then a canonical
   containment check, then framework protection (e.g. `send_from_directory`, `express.static`,
   `res.sendFile` with `root`), then least privilege of the process as damage limiter.
5. **Follow each uploaded file end to end:** receive → name → size → type check → storage location
   (inside an executing context or the web root?) → how it is served (Content-Type,
   Content-Disposition, origin).
6. **For each outbound request, decide who controls what.** Who controls the scheme, host, port and
   path? Is there an allowlist? Are redirects followed? Is DNS checked and pinned? Which internal
   services are reachable (debug/admin endpoints in the same repo or compose network, cloud metadata)?
7. **Check the deployment:** process user, file modes, web-root contents (DB files, sources,
   backups), directory listing.
8. **Decide per check** (pass/fail/partial/na/not_verified) with `file:line` evidence and the
   source→sink flow. Use `not_verified` when the deciding config (process user, proxy rules, egress
   firewall) is outside the repository.

## Checks

### FILE-01 — Path traversal in file access built from external data

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE I, T (E when writing) · CWE-22, CWE-23, CWE-36 · OWASP A01:2025 (A01:2021) · typically a *bug*. It is a *flaw* if no filename-validation concept exists at all (L01 notes).
- **Tier:** P1 — path traversal, Top 25 #6
- **Course:** L03/s9 path traversal (`http://www.host.com/../../../../../../etc/shadow`).
  - Lab 2 attack 6: `serveFile`/`storeFile` do `new FileReader(FILES_DIR + urlDecode(filename))`, so `GET ../../…/etc/passwd` reads any file and `PUT` overwrites it. Lab 2 attack 1 chains this with root to rewrite `/etc/shadow`.
  - Lab 1.1: an encoded cookie value is decoded and used as a path. The info leak plus the traversal are chained.
  - Lab 8 Ch3: `load_image.php?image=../database.db` dumps the SQLite DB, which leads to offline cracking.
  - L04 P3 s.9 names file names as typical exposed identifiers (`downloadFile?file=employee_list.docx`).
- **Applies when:** any filesystem read/write/delete/list/serve operation takes a path, or part of one, that is influenced by external data.
- **Look for:**
  - A base directory concatenated or joined with request data (`FILES_DIR + name`, `base + "/" + param`, `join(dir, param)`). The path then reaches open/read/write/delete/rename/copy/list/stat/download APIs with no allowlist and no containment check in between.
  - Endpoints for download, preview, image, thumbnail, export, report, attachment, language file or log viewer whose parameters are named `file`, `filename`, `path`, `name`, `image`, `doc`, `dir`, `folder`, `page`, `lang`, `template` or `src`.
  - **Write** sinks (store/PUT/save/cache/export). Traversal on write overwrites code, config, `authorized_keys`, cron files or `/etc/shadow`.
  - Internal paths or filenames round-tripped through the client (hidden fields, cookies, Base64/URL-encoded parameters). This is the information-exposure half of Lab 1.1.
  - Only one of several handlers validated. Lab 2 needed the check in **both** `serveFile` and `storeFile`.
  - Second-order paths: a filename stored earlier from user input and later used in a file operation.
- **Language hints:**
  - Java: `new File(base + x)`, `new FileInputStream/FileReader/FileWriter(...)`, `Paths.get(base, x)`, `Files.readAllBytes/newInputStream/write/delete/copy(...)`, `new FileSystemResource(x)`, `ResourceLoader.getResource("file:" + x)`, `ServletContext.getRealPath(x)`.
  - Node: `fs.readFile/createReadStream/writeFile/unlink/readdir(path.join(dir, req.query.f))`, `res.sendFile(x)` without `{root}`, `res.download(x)`.
  - Python: `open(os.path.join(BASE, name))`, `pathlib.Path(BASE) / name`, Flask `send_file(user_path)`, Django `FileResponse(open(...))`, `shutil.copy/move`, `os.remove`.
  - PHP: `file_get_contents/fopen/readfile/file/unlink/scandir($dir . $_GET['f'])`.
  - Go: `os.Open/ReadFile/WriteFile(filepath.Join(base, r.URL.Query().Get("f")))`. `http.ServeFile(w, r, name)` rejects `..` only in `r.URL.Path`, not in a `name` built from query params.
  - C#: `File.ReadAllBytes/OpenRead/WriteAllText(Path.Combine(base, x))`, `PhysicalFile(x, type)`, `new FileStream(x, ...)`.
  - Ruby: `send_file(params[:f])`, `File.read/open(File.join(dir, params[:f]))`, `IO.read(x)`.
- **Pass criteria:** every externally influenced file sink, on both read and write paths, is protected in one of these ways, and failure leads to rejection (deny, not repair):
  - (a) an **indirect reference**: ID → server-side mapping to a server-generated name;
  - (b) a strict **anchored allowlist** on the final, decoded name that excludes separators and `..`;
  - (c) a correct canonical containment check (FILE-03), ideally combined with (b).
- **Verify before reporting:**
  - Is the path segment really attacker-controlled? Constants, enums, `int` IDs and server-generated UUIDs are not.
  - Does the framework already confine the path? Examples: Flask `send_from_directory` (uses `safe_join`), `express.static`, `res.sendFile(name, {root})`, Spring `ResourceHttpRequestHandler`, Rails public file server, Go `http.FileServer`. These protect URL-path serving only, not your own code that builds paths from query params.
  - Does the reverse proxy normalize `../`? That applies to the URL path only, never to query/body values.
  - Is the code dead or test-only?
  - Is it really traversal? Access to *another user's legitimate file* in the same directory is IDOR, which belongs to AUTHZ-01.
- **Secure pattern:**
  - Preferred: don't let clients name files. Map an ID to a stored, server-generated filename. "Expose direct object identifiers only when necessary" (L04 P3 s.15), and avoid direct file access from web code where possible (L10 R9).
  - Acceptable, as taught in Lab 2: call a whitelist regex at the **start of every file handler**, then add a containment check as defence in depth:
    ```java
    // Lab 2: "^[a-zA-Z0-9_+=$%?.,:]{1,100}$" (no '/'); L04 P1 s.52: letters, maybe digits, one dot, <= 25 chars
    if (name == null || !name.matches("^[A-Za-z0-9_-]{1,64}(\\.[A-Za-z0-9]{1,8})?$")) return reject();
    Path p = BASE.resolve(name).normalize();          // BASE = absolute, normalized
    if (!p.startsWith(BASE)) return reject();          // Path.startsWith compares path elements
    ```
- **Insufficient fixes / anti-patterns:**
  - Denylisting or stripping `../`. `....//` becomes `../` after a single-pass replace, and encodings, `..\` and absolute paths bypass it [added]. Lab 8 Ch3 lists "blacklisting the literal `../`" as insufficient.
  - Blocking `/` on the raw string before decoding (Lab 2 attack 7).
  - Client-side checks only.
  - Checking only the extension (`x.png` suffix on a traversal path).
  - Renaming the sensitive file while keeping it reachable (Lab 8 Ch3).
  - Relying on least privilege alone. Lab 2 attack 1 shows it removes the capability, not the vulnerability.
- **Rating hints:**
  - Arbitrary **read** is usually High. It becomes Critical when it reaches secrets, keys, DB files or source that leads to further compromise (Lab 8 Ch3 DB dump → password cracking).
  - Arbitrary **write** is Critical: web shell, `/etc/shadow` under root (Lab 2 attack 1).
  - Remote and unauthenticated access with tool support pushes likelihood to High (OWASP RR ease of discovery: automated tools available, 9).
  - A confined process (non-root, read-only FS) lowers impact but not below Medium.
- **Fix constraints (for remediation tasks):**
  - Inventory existing stored names and make sure the allowlist accepts them. Otherwise migrate them to IDs. Do not silently break names containing spaces or umlauts if they were supported.
  - Keep the 404 vs 400 semantics clients rely on.
  - Regression tests: `../x`, `..%2Fx`, `%2e%2e%2f`, `..%252f`, `/etc/passwd`, `..\x`, `C:\x`, a NUL byte, plus a valid filename (and a valid subdirectory if the feature supports one) that must still work.

### FILE-02 — Decode/canonicalize before validating (encoded and double-encoded traversal)

- **Classification:** Kingdom K1 Input Validation and Representation (representation) · STRIDE I, T · CWE-180, CWE-174, CWE-172, CWE-22 · OWASP A01:2025 (A01:2021) · typically a *bug* (wrong order of operations).
- **Tier:** P1 — decode-then-validate decides the traversal verdict
- **Course:**
  - Lab 2 attack 7. `validateFilename` ran on the still-encoded `..%2F..%2Fetc%2Fpasswd` (`%` is allowed), then `urlDecode` in `serveFile` revived the `/`. The fix is to decode **once, centrally** in `processRequest` and remove the downstream `urlDecode` calls.
  - L08 v06 encoding attack: `URLDecoder.decode` inside a JPA `AttributeConverter` ran after `@Pattern` validation. Best practices: (1) don't decode at all if possible, (2) decode first, validate afterwards, (3) use sink-specific defences.
  - L03/s8: attackers encode attack data "such that only legitimate characters are used".
  - Lab 1.1: a Base64 cookie decoded into a path.
- **Applies when:** any decoding or normalization step (URL, Base64, HTML entities, Unicode normalization, custom escapes) touches data that ends up in a path or file name. The generic decode-before-validate ordering for all inputs is VAL-03. FILE-02 is the path/filename-sink instance; report a given flaw once and cross-reference VAL-03.
- **Look for:**
  - A decode call **after** the validation or allowlist check, or decoding scattered across downstream methods instead of done once at the trust boundary.
  - Double decoding. The framework already decoded the parameter and the code decodes again, so `%252e%252e%252f` becomes `%2e%2e%2f` and then `../`.
  - Validation allowing encoding meta-characters (`%`, `+`, `&`, `#`, `\`) together with a later decode.
  - Unicode normalization (NFKC) after the check [added]. Full-width `．．／` normalizes to `../`.
  - Checks for `/` only on systems that also accept `\` (Windows, some libraries) [added].
  - Legacy overlong UTF-8 (`%c0%af`) and `%00` truncation in old runtimes [added].
  - Validation on one variable while a different (raw or re-decoded) variable reaches the sink.
- **Language hints:**
  - Java: `URLDecoder.decode(...)`, `Base64.getDecoder().decode`, `URI.create(x).getPath()`, `Normalizer.normalize`, `AttributeConverter.convertToDatabaseColumn` that decodes.
  - Node: `decodeURIComponent`, `decodeURI`, `querystring.unescape`, `Buffer.from(x, 'base64')`, `String.prototype.normalize`.
  - Python: `urllib.parse.unquote/unquote_plus`, `base64.b64decode`, `unicodedata.normalize`, `html.unescape`.
  - PHP: `urldecode/rawurldecode` (on `$_GET`, which is already decoded), `base64_decode`, `html_entity_decode`.
  - Go: `url.PathUnescape/QueryUnescape`, `base64.StdEncoding.DecodeString`, `norm.NFKC`.
  - C#: `HttpUtility.UrlDecode`, `WebUtility.UrlDecode`, `Uri.UnescapeDataString`, `Convert.FromBase64String`.
  - Ruby: `CGI.unescape`, `URI.decode_www_form_component`, `Base64.decode64`.
- **Pass criteria:**
  - The value is decoded and normalized exactly once, at the boundary, before any security check.
  - The check runs on the same string the sink receives.
  - No decode step exists between validation and sink.
- **Verify before reporting:**
  - Does the framework's single decode happen before the check? This is normal and fine.
  - Does the later decode actually reach a file sink? It may only feed display text.
  - Does the allowlist exclude all encoding meta-characters, so that a later decode cannot create `/` or `..`?
- **Secure pattern:**
  - Preferred: don't decode inside the application at all (L08 best practice 1).
  - Otherwise decode once at the entry point, then validate with the allowlist (Lab 2 `processRequest` fix: `String argument = urlDecode(line.substring(indexSpace + 1));`), then use.
  - Keep sink-specific protections as well (FILE-01/03), which hold "even if input validation is done incorrectly" (L08).
- **Insufficient fixes / anti-patterns:**
  - Blocking `/` or `../` in the raw, encoded string (Lab 2 attack 7).
  - "Simply don't support URL encoding" is named as the easy fix but rejected when encoding is a required feature (Lab 2). Use decode-then-validate instead.
  - Recursive stripping of `%2e` patterns (denylist).
- **Rating hints:**
  - Same impact as FILE-01, because it is the bypass that re-enables traversal.
  - Likelihood is high once a validator exists but runs before the decode: attackers routinely try `%2F`/`%252F`.
  - A latent wrong order where the allowlist excludes `%` is a lower-rated *security bug* (cf. L08 "security bug vs vulnerability").
- **Fix constraints (for remediation tasks):**
  - Move the decode to the boundary without decoding twice.
  - Clients that legitimately send encoded names must still work.
  - Regression tests: `..%2F`, `..%252F`, `%2e%2e/`, `..%5c`, full-width dots, and a legitimately encoded name (e.g. a space as `%20`, if supported).

### FILE-03 — Canonical containment check and path-join pitfalls (absolute paths, prefix checks, symlinks)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE I, T · CWE-22, CWE-36, CWE-59, CWE-41 · OWASP A01:2025 (A01:2021) · typically a *bug*.
- **Tier:** P1 — containment check is core traversal evidence
- **Course:**
  - L03 K1 path traversal fix in the extract: canonicalize (`getCanonicalPath`/`realpath`), then verify that the path starts with the allowed base directory [added in course extract].
  - Lab 1.1 fix: "resolve+canonicalize and confirm the result stays under the intended base directory" [added].
  - Course lesson: validate the exact form that is used, after canonicalization.
- **Applies when:** the code relies on joining and checking paths (rather than an ID mapping or a separator-free allowlist) to confine file access.
- **Look for:**
  - Join functions that **discard the base when the second argument is absolute**:
    - Python `os.path.join('/srv/f', '/etc/passwd')` → `/etc/passwd`, and the same with `pathlib`;
    - Java `Paths.get(base).resolve("/etc/passwd")` → `/etc/passwd`;
    - C# `Path.Combine(@"C:\f", @"C:\Windows\win.ini")` → second argument;
    - Node `path.resolve(base, '/etc/passwd')` → `/etc/passwd`;
    - Ruby `File.expand_path('/etc/passwd', base)` → `/etc/passwd`.
  - Joins that **keep `..`**: Node `path.join('/srv', '../etc')` → `/etc`, Go `filepath.Join('/srv/f', '../../etc/passwd')` → `/etc/passwd`.
  - **String-prefix** containment checks without a trailing separator. `startsWith("/srv/files")` accepts `/srv/files-secret/...`.
  - Prefix checks on the **non-canonical** string (before `..` or symlink resolution). Java `getAbsolutePath()` does not resolve `..`. `normalize()` does not resolve symlinks.
  - Case-insensitive filesystems (Windows/macOS) compared case-sensitively [added].
  - Windows specifics [added]: drive-relative `C:x`, UNC `\\host\share` (also leaks NTLM credentials), device names (`CON`, `NUL`), trailing dots/spaces, alternate data streams `x.jsp::$DATA`.
  - Symlinks inside the allowed directory pointing outside, created by uploads or archive extraction (see FILE-15).
  - PHP loose comparison: `if (strpos($real, $base) == 0)` is true when `strpos` returns `false` [added].
- **Language hints:**
  - Java: safe form is `Path p = BASE.resolve(x).normalize(); p.startsWith(BASE)` (element-wise), or `toRealPath()` / `getCanonicalPath()` + `startsWith(base + File.separator)`.
  - Node: `const full = path.resolve(base, x); if (!full.startsWith(base + path.sep)) reject;` and use `fs.realpath` when symlinks are possible.
  - Python: `full = os.path.realpath(os.path.join(base, x)); os.path.commonpath([full, base]) == base`, or `Path.resolve().is_relative_to(base)` (3.9+). Flask/Werkzeug `safe_join`.
  - PHP: `$real = realpath($base . '/' . $x); if ($real === false || strpos($real, $base . DIRECTORY_SEPARATOR) !== 0) reject;` with `open_basedir` as defence in depth.
  - Go: `filepath.IsLocal(x)` (1.20+), `filepath.Rel(base, full)` must not start with `..`, `os.Root`/`os.OpenInRoot` (1.24+).
  - C#: `var full = Path.GetFullPath(Path.Combine(baseFull, x)); full.StartsWith(baseFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)`. Note `Path.Join` does not reset on rooted paths but still allows `..`.
  - Ruby: `full = File.expand_path(x, base); full.start_with?(base + File::SEPARATOR)`, `Pathname#cleanpath`, `File.realpath`.
- **Pass criteria:**
  - Containment is checked on the canonical absolute path, using a path-element comparison or prefix + separator, against a canonical base.
  - Absolute inputs are rejected.
  - Symlinks are resolved (or not followed) where an attacker can create them.
  - Rejection on failure.
- **Verify before reporting:** a separator-free allowlist (FILE-01 b) that runs first already makes these pitfalls unreachable. Report them then only as hardening (Low). Confirm the platform before reporting Windows-only issues.
- **Secure pattern:** allowlist first (FILE-01), then canonical containment. Where available, use root-confined APIs (Go `os.Root`, `openat2(RESOLVE_BENEATH)` on Linux [added], chroot/containers) so the OS enforces confinement.
- **Insufficient fixes / anti-patterns:**
  - `normalize()` without the subsequent containment check.
  - `contains("..")` checks (miss absolute paths).
  - Checking `basename(x) == x` while still joining with `os.path.join` semantics on absolute inputs.
- **Rating hints:** a broken check that is the *only* defence has the same impact as FILE-01. A broken check behind a correct allowlist is Low (defence in depth).
- **Fix constraints (for remediation tasks):**
  - Legitimate subdirectory access, if a feature, must keep working (allow `/` only inside the confined root).
  - Paths stored in the DB must still resolve.
  - Regression tests: absolute path, sibling-prefix directory (`/srv/files-x`), symlink to outside, mixed-case base on case-insensitive FS, and a valid nested file.

### FILE-04 — Upload stores the file under a client-controlled name or path

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, E · CWE-22, CWE-73, CWE-434 · OWASP A01:2025 (A01:2021) / A06:2025 (A04:2021) · typically a *bug*.
- **Tier:** P1 — client-controlled storage names, ASVS L1
- **Course:**
  - Lab 8 Ch5. A Tomcat 7 CMS used PLUpload (`unique_names:false`). The multipart field `name` set the stored path unfiltered. `name=../../examples/shell.jsp` climbed out of the non-executing `ROOT/upload/` into the JSP-executing `examples` context, and `/examples/shell.jsp?file=/var/gold.txt` then read arbitrary files.
  - Fix taught: generate server-side random filenames and ignore the client name; canonicalize and confine to the upload dir; store outside executing contexts.
  - Insufficient: trusting the client name after an extension check.
- **Applies when:** the application accepts file uploads (multipart, chunked/resumable uploaders, base64-in-JSON, raw PUT bodies).
- **Look for:**
  - The destination built from the client-supplied filename (`originalname`, `getOriginalFilename()`, `$_FILES[..]['name']`, `FileName`) or from **any other client field** (PLUpload `name`, `chunk`, `path`, `folder`, `dir`, `key`).
  - Chunked or resumable uploads where chunk/file identifiers are client-chosen and become filesystem names.
  - Overwrite of existing files: same name, no uniqueness, `unique_names:false`. Overwriting another user's file or a config is also an integrity issue.
  - Sanitizers that only strip leading directories in one separator style, or that run before decoding (FILE-02).
  - Raw `PUT /files/<name>` handlers (Lab 2 `storeFile`).
- **Language hints:**
  - Java: `MultipartFile.getOriginalFilename()` (Spring: "supplied by the client … could contain `..`"), Servlet `Part.getSubmittedFileName()`, Commons FileUpload `FileItem.getName()`, `transferTo(new File(dir, name))`, `Files.copy(in, dir.resolve(name))`.
  - Node: multer `diskStorage({ filename: (req, file, cb) => cb(null, file.originalname) })`, formidable `originalFilename`, express-fileupload `req.files.f.mv(dir + name)`, busboy `info.filename`.
  - Python: Flask `request.files['f'].filename` (use `werkzeug.utils.secure_filename`, which may return `''`, or better a UUID), Django `UploadedFile.name` with a custom `upload_to` callable or `FileSystemStorage.save(name, ...)`.
  - PHP: `move_uploaded_file($_FILES['f']['tmp_name'], $dir . $_FILES['f']['name'])` or `$_POST['name']`.
  - Go: `multipart.FileHeader.Filename` / `Part.FileName()` (recent Go strips directories; still regenerate), `os.Create(filepath.Join(dir, fh.Filename))`.
  - C#: `IFormFile.FileName` / `ContentDisposition` filename (Microsoft docs: never trust; use `Path.GetRandomFileName()`).
  - Ruby: `params[:file].original_filename`, `File.open(Rails.root.join('uploads', name), 'wb')`. ActiveStorage/Shrine/CarrierWave keys are generated (usually safe).
- **Pass criteria:**
  - The storage name and location are generated server-side (UUID/random + server-chosen extension from the allowlist).
  - The original name is kept only as metadata (DB column), sanitized when displayed or sent in headers.
  - No client field influences the directory.
- **Verify before reporting:**
  - Storage libraries that generate keys (ActiveStorage, S3 SDK with a server key, Django default storage with `get_available_name`).
  - Object stores (S3/GCS) where `../` is just part of a key. That is not filesystem traversal, but check for prefix/tenant escape and later local writes.
  - Framework stripping of directory parts.
- **Secure pattern:** `String stored = UUID.randomUUID() + "." + allowedExt; Files.copy(in, UPLOAD_DIR.resolve(stored));` and persist `(id, owner, stored, originalNameForDisplay)`. Serve by ID (FILE-01 a).
- **Insufficient fixes / anti-patterns:**
  - Checking only the extension of the client name (Lab 8 Ch5).
  - Making only the upload directory non-executing while traversal can still reach an executing context (Lab 8 Ch5).
  - `basename()` alone on systems where `\` is not a separator for the function but is for the OS [added].
- **Rating hints:** Critical when the write can reach an executing context or code/config (web shell → RCE, Lab 8 Ch5). High when it only allows arbitrary overwrite of data files. Authentication required for upload lowers likelihood somewhat (OWASP RR size).
- **Fix constraints (for remediation tasks):**
  - Users must still see their original filename in the UI and in downloads (store it as metadata).
  - Migrate existing stored files or keep a lookup.
  - Regression tests: upload with `name=../../x.jsp`, `..%2f`, absolute path, a duplicate name (no overwrite), plus a normal upload that is retrievable.

### FILE-05 — Uploaded content can execute or is accepted without a type allowlist

- **Classification:** Kingdom K1 Input Validation and Representation, plus K* Environment (executing server contexts) · STRIDE E, T · CWE-434, CWE-646 · OWASP A06:2025 (A04:2021) · a *flaw* if no type/location policy exists, otherwise a *bug*.
- **Tier:** P1 — executable uploads, CWE-434, ASVS L1
- **Course:**
  - Lab 8 Ch5 (JSP web shell "jsp File Browser" written into Tomcat `examples`). Fix: allowlist content types/extensions; store uploads outside any executing context; serve as static, non-executable content or from a separate domain; disable/remove the Tomcat `examples` app.
  - L04 App s.14: remove default webapps `docs`, `examples`, `manager` in production.
  - L06 S06-21: turn off unneeded upload/download features (minimize attack surface).
- **Applies when:** uploads are accepted and stored on a server that runs code (servlet container, PHP/CGI handler, IIS, app with a dynamic plugin/template directory).
- **Look for:**
  - No extension allowlist, or a **denylist** (`.jsp`, `.php`) that misses `.jspx`, `.jspf`, `.phtml`, `.php5`, `.phar`, `.shtml`, `.asp`/`.aspx`/`.cer`, `.cgi`, `.pl`, `.py` or case variants [added].
  - Checking the *first* rather than the *last* extension (`shell.jsp.png` vs `shell.png.jsp`).
  - Trusting the client-declared MIME type (`MultipartFile.getContentType()`, `$_FILES['type']`, multer `file.mimetype`, `IFormFile.ContentType`) instead of sniffing content.
  - Storage under the web root or inside a directory with a code handler: `webapps/ROOT/…`, `public/`, `static/`, `wwwroot/`, PHP document root, `WEB-INF`-less servlet paths.
  - Uploadable server config files (`.htaccess`, `web.config`, `.user.ini`) that change handlers [added].
  - Upload directories that also host templates or plugins loaded at runtime.
  - Image processing of untrusted files with dangerous delegates [added]: ImageMagick policy not restricting `MSL`/`URL`/`EPHEMERAL`/`PS`/`SVG` coders; exiftool < 12.24 DjVu RCE (CVE-2021-22204); Ghostscript. Renderer isolation and engine settings are FILE-16.
  - Windows name tricks [added]: NTFS alternate data streams (`shell.asp::$DATA`, `x.php:.jpg`) and 8.3 short names (`SHELL~1.ASP`) that bypass extension checks.
  - Files served or forwarded to other users with no malware scan or content disarm and reconstruction (CDR) step (ASVS 5.0 5.4.3, L2) [added].
- **Language hints:**
  - Java: sniff with Apache Tika `new Tika().detect(stream)` / `Files.probeContentType` (extension-based!). Tomcat contexts under `webapps/`. Spring `spring.web.resources.static-locations` pointing to the upload dir.
  - Node: `file-type` (magic bytes), multer `fileFilter` that checks only `file.mimetype` (client value). `express.static(uploadDir)` serves uploads.
  - Python: `python-magic` / `filetype`, Pillow `Image.open().verify()` plus re-encode. Django `FileExtensionValidator` (extension only).
  - PHP: `finfo_file(finfo_open(FILEINFO_MIME_TYPE), $tmp)`, `getimagesize` (polyglots pass), uploads below `DocumentRoot`, `AddHandler`/`SetHandler` in `.htaccess`.
  - Go: `http.DetectContentType(first512)`.
  - C#: `FileExtensionContentTypeProvider`, uploads to `wwwroot`, IIS handler mappings.
  - Ruby: `Marcel::MimeType.for(io)`, CarrierWave `extension_allowlist`/`content_type_allowlist`, uploads under `public/`.
- **Pass criteria:**
  - Allowlist of extensions *and* sniffed content types, matched to each other.
  - Storage outside the web root and outside any directory/context with a code handler (or in an object store).
  - Files are never executed, included or interpreted.
  - Risky types (HTML, SVG, XML) are either rejected or served as attachments (FILE-13).
  - Image uploads re-encoded where feasible [added].
  - Files that other users download pass an AV or CDR step first (ASVS 5.0 5.4.3) [added].
- **Verify before reporting:**
  - Is the upload directory actually mapped to an executing handler in the deployment (container config, web-server config)? If that config is not in the repo, report `not_verified` with the evidence of the storage location.
  - Object storage (S3) with no execution path lowers the risk to content-type/XSS issues (FILE-13).
- **Secure pattern:** server-generated name (FILE-04) + extension from allowlist + content sniffing + storage outside web root + delivery through a controller that sets safe headers (FILE-13). Remove sample apps and unneeded contexts (L04 App s.16).
- **Insufficient fixes / anti-patterns:**
  - Extension denylists.
  - Client MIME checks.
  - `getimagesize`/magic-byte check alone (polyglot JPEG+PHP) [added].
  - Hiding the upload URL (security by obscurity, L06 S06-27).
  - A non-executing upload dir while another executing context is reachable via traversal (Lab 8 Ch5).
- **Rating hints:**
  - Executable upload reachable over HTTP = Critical (RCE, typically as the server user; root in Lab 8 Ch2 style deployments).
  - Missing type allowlist with no execution path = Medium (stored XSS via HTML/SVG, malware hosting).
- **Fix constraints (for remediation tasks):**
  - Agree on the list of legitimately uploaded types with the feature owner and keep them working.
  - Existing files in the web root need migration plus redirects.
  - Regression tests: `.jsp`/`.php` upload rejected, `x.png.jsp` rejected, PNG with PHP payload not executable, valid PNG/PDF accepted and downloadable.

### FILE-06 — Local file inclusion: code, templates or modules loaded by a client-influenced name

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE I, E · CWE-98, CWE-829, CWE-22 · OWASP A05:2025 (A03:2021) · typically a *bug*.
- **Tier:** P1 — LFI, high impact, quick sink grep
- **Course:**
  - Lab 8 Ch3 (Path Traversal / **Local File Inclusion**). `load_image.php?image=` reads `../login.php` source and `../database.db`.
  - L04 App s.40-47 forwards: `authentication_check?onsuccess=admin.jsp`. A forward target from a parameter reaches unauthorized resources; fix by whitelisting and an authorization check.
  - The course frames the root cause as K1: unvalidated data chooses which file is processed.
- **Applies when:** the code includes, requires, imports, renders or forwards to a file or template whose name comes from external data.
- **Look for:**
  - Dynamic include/require/import with request data: page routers like `?page=about` → `include($page . '.php')`.
  - Template or view names from requests (`res.render(req.query.view)`, returning `"views/" + param` from an MVC controller).
  - Server-side forwards to a parameter (`getRequestDispatcher(param).forward`).
  - Language files (`lang=../../x`) and plugin loaders.
  - Inclusion of files the attacker can write (uploads, logs, sessions) → LFI-to-RCE (log poisoning) [added].
- **Language hints:**
  - PHP: `include/require/include_once/require_once($_GET[...])`. With `allow_url_include=On` this becomes RFI. `php://filter/convert.base64-encode/resource=` leaks source [added].
  - Java: `request.getRequestDispatcher("/WEB-INF/" + p + ".jsp").forward(...)`, `<jsp:include page="${param.p}"/>`, Spring controller `return userInput;` as view name (view-name manipulation; template-expression evaluation is SSTI → INJ).
  - Node: `require(req.query.m)`, `import(x)`, `res.render(req.params.view)`.
  - Python: `importlib.import_module(x)`, `__import__(x)`, `render_template(request.args['t'])`, Jinja `env.get_template(x)`.
  - Go: `template.ParseFiles(filepath.Join(dir, x))`.
  - C#: `View(userInput)`, `PartialView(x)`, `Server.Execute/Transfer(x)`.
  - Ruby: `render params[:template]` / `render file:` (CVE-2016-0752) [added], `require params[:x]`, `load`.
- **Pass criteria:** names are selected from a server-side allowlist/map (`{"about": "about.php"}`), never built by concatenation. Forwards use fixed targets or an allowlist plus an authorization check (L04 App s.47).
- **Verify before reporting:** the framework may resolve templates only from a fixed directory and reject `..`. Even then, choosing *any* template in that directory may expose admin views. Check whether that matters.
- **Secure pattern:** `Map<String,String> PAGES = Map.of("about","about","contact","contact"); String v = PAGES.get(p); if (v == null) return notFound(); return v;`
- **Insufficient fixes / anti-patterns:** appending a fixed extension (`$page . '.php'`), which is bypassed with traversal to other `.php` files or with `php://` wrappers. Stripping `../` (FILE-01).
- **Rating hints:** inclusion of attacker-writable files or remote URLs = Critical (RCE). Source/config disclosure = High (secrets, further vulns; Lab 8 Ch3 learned the hash scheme from `login.php`).
- **Fix constraints (for remediation tasks):** keep every existing page/template key working (enumerate them for the allowlist). Regression tests: unknown key → 404, traversal key → 404, every existing page still renders.

### FILE-07 — Server-side request forgery: outbound request targets influenced by external data

- **Classification:** Kingdom K1 Input Validation and Representation (target not validated) / K2 API Abuse · STRIDE I, E, S (the request carries the server's network position and identity) · CWE-918 · OWASP A01:2025 (A10:2021) · a *flaw* if the feature has no destination policy, otherwise a *bug*.
- **Tier:** P1 — SSRF sources, Top 10 core
- **Course:**
  - Lab 5.5: a community-post image link fetched server-side reached an internal-only resource. The returned image's EXIF *Image Description* (read with `exiftool`) carried the flag and passwords.
  - Lab 3.5: SSRF via XXE (`<!ENTITY xxe SYSTEM "http://127.0.0.1:8888/debug">`) leaked the MySQL password and JWT signing key.
  - L04 P1 s.55: XML external entities fetch remote URLs.
  - Lesson: "SSRF appeared twice … same class, different sink".
- **Applies when:** the server performs outbound requests (HTTP, FTP, SMTP, DNS, cloud SDK calls, headless browsers, converters) where any part of the target comes from users, stored user data or uploaded documents.
- **Look for:**
  - URL/host/port/path parameters: `url`, `uri`, `link`, `src`, `image`, `avatar`, `feed`, `webhook`, `callback`, `redirect`, `target`, `host`, `endpoint`, `proxy`.
  - Features: "import from URL", link preview/unfurl, avatar or image fetchers, webhooks (incl. "test webhook" buttons), RSS readers, proxy/fetch endpoints, OIDC/OAuth discovery (`jwks_uri`, `request_uri`), SAML metadata URLs, git/package fetchers.
  - Converters that fetch embedded resources from user documents: HTML→PDF (wkhtmltopdf, headless Chrome/Puppeteer `page.goto`/`setContent`), SVG/office/image converters (ImageMagick, LibreOffice), ffmpeg playlists [added].
  - **Partial control**: user data concatenated into an internal URL (`"http://internal-api/users/" + id` with `id=../admin`, or a host taken from the `Host` header).
  - XML parsers resolving external entities (the parser config itself → INJ; record the SSRF reachability here).
  - Stored URLs fetched later by background jobs (second order).
- **Language hints:**
  - Java: `new URL(u).openStream()/openConnection()`, `HttpClient.send(HttpRequest.newBuilder(URI.create(u)))`, `RestTemplate.getForObject/exchange(u)`, `WebClient.get().uri(u)`, OkHttp `Request.Builder().url(u)`, Apache `HttpGet(u)`, `ImageIO.read(new URL(u))`.
  - Node: `fetch(u)`, `axios.get(u)`, `got(u)`, `http(s).get(u)`, `needle`, `superagent`, Puppeteer `page.goto(u)`.
  - Python: `requests.get(u)`, `httpx.get(u)`, `urllib.request.urlopen(u)`, `aiohttp.ClientSession().get(u)`, `PIL.Image.open(urlopen(u))`.
  - PHP: `file_get_contents($u)`, `fopen($u)`, `curl_setopt($ch, CURLOPT_URL, $u)`, `getimagesize($u)`, `simplexml_load_file($u)`, `new SoapClient($wsdl)`.
  - Go: `http.Get(u)`, `http.NewRequest(m, u, b)` + `client.Do`.
  - C#: `HttpClient.GetAsync(u)`, `WebClient.DownloadString(u)`, `WebRequest.Create(u)`.
  - Ruby: `URI.open(u)` (open-uri), `Net::HTTP.get(URI(u))`, `HTTParty.get(u)`, `Faraday.get(u)`, `RestClient.get(u)`.
- **Pass criteria:** each outbound request either uses a fixed, server-configured destination (user input only as a validated, encoded parameter or path ID), or applies the destination controls of FILE-08. Converters run with network access disabled or restricted.
- **Verify before reporting:**
  - Does the attacker really influence the target? Admin-only configuration is lower risk but still relevant for multi-tenant SaaS.
  - Is the fetched response returned or otherwise observable? Blind SSRF still allows internal port scans and state-changing internal calls.
  - Are egress controls in the repo (network policies, proxy config)? If they are not visible, mark FILE-08 `not_verified` rather than pass.
- **Secure pattern:**
  - Preferred: avoid user-supplied URLs. Accept an ID or an upload instead, or use an allowlist of partner hosts.
  - Otherwise use FILE-08 controls plus egress filtering at the infrastructure level (Lab 8 Ch2 infra fix: egress filtering).
- **Insufficient fixes / anti-patterns:**
  - Relying on "the internal service is not reachable from the Internet". That is exactly what SSRF bypasses.
  - Validating only in the client.
  - Hiding the parameter.
- **Rating hints:**
  - Reaching cloud metadata or credential endpoints, internal admin/debug services (Lab 3.5: DB password + JWT key) or file:// = Critical/High.
  - Blind with only port scanning = Medium/Low.
  - Unauthenticated features (link preview on a public form) raise likelihood.
- **Fix constraints (for remediation tasks):**
  - List the legitimate external destinations (partner APIs, user-chosen public websites?) before restricting.
  - Keep timeouts and size limits reasonable for real use.
  - Regression tests: public allowed URL works; `http://127.0.0.1`, `http://169.254.169.254/`, `http://[::1]`, `http://2130706433`, `file:///etc/passwd` and a redirect to an internal IP are rejected.

### FILE-08 — SSRF destination controls: scheme/host allowlist, internal ranges, redirects, DNS

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE I, E · CWE-918, CWE-367 (DNS rebinding check/use gap), CWE-601 · OWASP A01:2025 (A10:2021) · typically a *bug* (incorrect validation).
- **Tier:** P1 — SSRF to metadata, by tier definition
- **Course:** Lab 3.5 and Lab 5.5 fix wording: "allow-list permitted destinations/schemes for server-initiated fetches; block internal/loopback ranges; egress allow-list" [added in lab extract]. L03 K1: whitelist over blacklist. L04 principle: "always assume the developer made mistakes", so test the check, not its existence.
- **Applies when:** FILE-07 found an outbound request whose destination is (partly) user-controlled and the code attempts to validate it.
- **Look for:**
  - **Substring or suffix host checks**: `url.contains("partner.com")`, `host.endsWith("partner.com")` (accepts `evilpartner.com`). Regexes without anchors.
  - Parser differentials [added]: userinfo `http://partner.com@evil.com`, `http://evil.com#@partner.com`, backslashes `http://evil.com\@partner.com`; validating with one parser and fetching with another.
  - Internal ranges not blocked: loopback `127.0.0.0/8`, `::1`; `0.0.0.0`; RFC 1918 `10/8`, `172.16/12`, `192.168/16`; link-local `169.254/16` (metadata `169.254.169.254`, `fd00:ec2::254`, AWS ECS task credentials `169.254.170.2`, EKS Pod Identity `169.254.170.23` [added]); `100.64/10`; ULA `fc00::/7`; IPv4-mapped IPv6 `::ffff:127.0.0.1`; NAT64 `64:ff9b::/96` embedding an internal IPv4 [added].
  - Alternative IP notations: `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`.
  - DNS names resolving to internal IPs (`127.0.0.1.nip.io`, attacker DNS), and metadata host names such as `metadata.google.internal` [added].
  - **Check-then-fetch with a second DNS resolution** (DNS rebinding) instead of pinning the validated IP. Retries and Happy-Eyeballs fallbacks that re-resolve or dial a different address than the validated one [added].
  - **Redirects followed** without re-validating each hop. Open redirects on allowlisted hosts.
  - Scheme not restricted (see FILE-09). Ports not restricted (internal Redis/SMTP via `gopher://`/CRLF).
  - Full response reflected to the client. No timeout or response size cap.
- **Language hints:**
  - Java: `InetAddress.getAllByName(h)` + `isLoopbackAddress/isSiteLocalAddress/isLinkLocalAddress/isAnyLocalAddress`. `isSiteLocalAddress` misses ULA `fc00::/7` and `100.64/10` [added]. Use `HttpClient.newBuilder().followRedirects(Redirect.NEVER)` and connect to the checked IP.
  - Node: resolve with `dns.lookup` + `ipaddr.js` `range()`. Use agents such as `request-filtering-agent` / `ssrf-req-filter`. axios `maxRedirects: 0`, `fetch(u, {redirect: 'manual'})`.
  - Python: `ipaddress.ip_address(ip).is_global` (normalize `ipv4_mapped` first), `requests.get(u, allow_redirects=False, timeout=…)`, a pinned-IP adapter (e.g. `advocate`).
  - PHP: `filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)` or `FILTER_FLAG_GLOBAL_RANGE` (8.2+), `CURLOPT_FOLLOWLOCATION=false`, `CURLOPT_PROTOCOLS=CURLPROTO_HTTP|CURLPROTO_HTTPS`, `CURLOPT_RESOLVE` to pin.
  - Go: `net.Dialer{Control: func(network, addr string, c syscall.RawConn) error {…}}` validates the *actually dialed* IP (best against rebinding). `ip.IsLoopback/IsPrivate/IsLinkLocalUnicast`, `http.Client{CheckRedirect: …}`.
  - C#: `SocketsHttpHandler.ConnectCallback` to validate the connected IP, `HttpClientHandler.AllowAutoRedirect = false`.
  - Ruby: `Resolv.getaddresses` + `IPAddr#private?/loopback?/link_local?`, `ssrf_filter` gem, `Net::HTTP` (no auto-redirect) vs open-uri (follows redirects).
- **Pass criteria:**
  - Exact-match allowlist of scheme (`https`, maybe `http`), host and port (no suffix or wildcard domain matching unless the parent domain is fully controlled) [added].
  - **Or**, for "any public URL" features: resolve once, reject all non-global addresses (after normalizing IPv4-mapped, NAT64 and alternative notations), connect to the validated IP (also on retries and address fallbacks), disable redirects or re-validate every hop (ASVS 5.0 15.3.2), and enforce timeouts and size limits.
  - The response is not reflected raw.
- **Verify before reporting:**
  - Is an egress proxy or firewall enforcing the policy (outside the repo → `not_verified`)?
  - Is the cloud metadata service hardened (IMDSv2 hop limit)? That is defence in depth only.
  - Does the HTTP library used actually support the schemes or redirects you claim?
- **Secure pattern:**
  ```go
  dialer := &net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
      host, _, _ := net.SplitHostPort(addr); ip := net.ParseIP(host)
      if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() { return errBlocked }
      return nil }}
  ```
  Plus an infrastructure egress allowlist (Lab 8 Ch2 infra).
- **Insufficient fixes / anti-patterns:**
  - Denylisting `localhost`/`127.0.0.1` strings.
  - Validating the hostname but not the resolved IP.
  - Validating before redirects.
  - `contains`/`endsWith` host checks.
- **Rating hints:** as FILE-07. A bypassable check counts the same as no check once a bypass is concrete. Report the concrete bypass (e.g. redirect from an allowed host) as evidence.
- **Fix constraints (for remediation tasks):**
  - Legitimate redirects (e.g. CDN `301`) may need per-hop re-validation instead of disabling redirects.
  - IPv6-only destinations must still work if supported.
  - Regression tests for every notation listed under "Look for".

### FILE-09 — URL-capable file APIs and dangerous schemes (file://, jar:, php://, gopher://, pipes)

- **Classification:** Kingdom K2 API Abuse (wrong assumption about what an API accepts, L03/s10) · STRIDE I, E · CWE-73, CWE-918, CWE-98 · OWASP A01:2025 (A10:2021) / A05:2025 (A03:2021) · typically a *bug*.
- **Tier:** P2 — scheme semantics need API knowledge
- **Course:**
  - Lab 3.4: `SYSTEM "file:///etc/shadow"` read via XXE.
  - Lab 3.5: `http://` entity → SSRF.
  - L03/s10: developers make "incorrect assumptions about the offered functionality" of an API.
  - The wrappers below are [added].
- **Applies when:** code passes externally influenced strings to APIs that accept URLs or special prefixes (not only plain paths), or to HTTP clients that support non-HTTP schemes.
- **Look for:**
  - "File" APIs that also open URLs. PHP `file_get_contents/fopen/include/copy/getimagesize/simplexml_load_file` accept `http://`, `ftp://`, `php://filter`, `php://input`, `data://`, `phar://` (PHP < 8: metadata deserialization on any file op), `expect://`, `zip://`.
  - URL APIs that also open files. Java `new URL(x).openStream()` (`file:`, `jar:`, `ftp:`), Python `urllib.request.urlopen` (`file://`), .NET `WebRequest.Create`/`WebClient` (`file://` → `FileWebRequest`).
  - Spring `ResourceLoader.getResource(x)` / `@Value` resources with `classpath:`, `file:`, `url:` prefixes → reading `application.properties` and secrets.
  - Ruby `Kernel#open(x)` / `IO.read(x)` / `URI.open` in old open-uri. A leading `|` runs a **shell command**.
  - libcurl with all protocols enabled (`gopher://`, `dict://`, `file://`), allowing raw TCP payloads to internal Redis/SMTP.
  - Image libraries resolving `url:`/`https:` coders (ImageMagick) or SVG `xlink:href` to `file://`.
- **Language hints:**
  - Java: `new URL(u).openStream()`, `ImageIO.read(URL)`, `ResourceLoader.getResource(u)`, `UrlResource(u)`.
  - Node: `fs.readFile(new URL(u))` (accepts `file:` URLs). `fetch`/axios support http(s)/data only (blob/data handling varies).
  - Python: `urllib.request.urlopen(u)`, `pandas.read_csv(u)`/`read_html(u)` (fetch URLs and files) [added].
  - PHP: wrappers as above; `allow_url_fopen` (default On), `allow_url_include` (default Off).
  - Go: `http.Get` supports http(s) only unless `Transport.RegisterProtocol("file", http.NewFileTransport(...))`.
  - C#: `WebClient.DownloadString("file:///…")`, `XmlReader.Create(u)`.
  - Ruby: `open(u)`, `URI.open(u)`, `IO.read(u)`; prefer `File.open`/`File.read` for files and `URI.parse(u)` + scheme check + `Net::HTTP` for URLs.
- **Pass criteria:**
  - Externally influenced values are parsed and checked for scheme (`https?` only) before reaching URL-capable APIs.
  - File APIs receive only confined local paths (FILE-01/03).
  - Wrappers and unneeded protocols are disabled (`CURLOPT_PROTOCOLS`, `allow_url_include=Off`, ImageMagick `policy.xml`).
- **Verify before reporting:** confirm the runtime version supports the wrapper or scheme (e.g. phar deserialization is pre-PHP 8; Ruby versions differ in `Kernel#open` pipe handling).
- **Secure pattern:** `URI uri = URI.create(u); if (!Set.of("https").contains(uri.getScheme())) reject();` then continue with FILE-08. For local files use pure file APIs with a confined path.
- **Insufficient fixes / anti-patterns:** denylisting `file://` only (case variants, `FILE:`, `jar:file:`, `netdoc:` in old JDKs [added]). Checking `startsWith("http")`, which also accepts `httpx://` and is bypassed by leading whitespace in some parsers.
- **Rating hints:** a pipe in Ruby `open` = Critical (RCE). `file://` or `php://filter` reads = High. `gopher://` to internal services = High/Critical depending on the reachable service.
- **Fix constraints (for remediation tasks):** keep legitimate http(s) fetches and local file reads working. Regression tests: `file:///etc/passwd`, `FILE:///…`, `php://filter/…`, `|id`, `gopher://127.0.0.1:6379/_…` are rejected.

### FILE-10 — Internal-only services and debug endpoints that trust network position (SSRF/XXE amplifiers)

- **Classification:** Kingdom K3 Security Features (missing authentication/access control) / K* Environment · STRIDE I, E · CWE-306, CWE-668, CWE-200, CWE-290 · OWASP A01:2025 (A01:2021) / A02:2025 (A05:2021) · typically a *flaw*.
- **Tier:** P2 — network-position trust needs architecture view
- **Course:**
  - Lab 3.5: a hidden debug endpoint bound to `127.0.0.1:8888` returned the MySQL password and the JWT signing key once reached via XXE-SSRF. Fix: "don't bind sensitive/debug endpoints so the server can reach them unrestricted; don't expose secrets via internal endpoints".
  - L06 DiD review question: "Are internal-only endpoints still authenticated and validated, or do they rely on network position alone?"
  - L06 Minimize Attack Surface: "Does the service bind to `0.0.0.0` when it should listen on localhost?" and unused debug endpoints/management interfaces.
- **Applies when:** the repository contains or deploys more than a single public endpoint (admin/debug/metrics/health endpoints, sidecars, internal microservices, docker-compose services).
  - FILE-10 owns services that rely on **loopback or internal-network position**, i.e. those reachable via SSRF/XXE.
  - Admin and debug interfaces reachable on the **public listener** are AUTHZ-14.
  - The secret *content* of diagnostic output is DATA-15.
  - The configuration toggles that expose management endpoints are CFG-05.
  - Report each endpoint once and cross-reference.
- **Look for:**
  - Debug, diagnostic or management endpoints without authentication that print config, env vars, secrets or heap: `/debug`, `/env`, `/config`, `/actuator/*`, `/heapdump`, `/metrics`, `/console`, `/admin`, `/_internal`.
  - Authorization by source address (`if remoteAddr == "127.0.0.1"`, `request.getRemoteAddr()`, `req.ip`, `X-Forwarded-For`/`X-Real-IP` trusted without a trusted-proxy config). This is spoofable or reachable via SSRF (cf. L03/s11 wrong security assumptions).
  - Internal microservices without authentication between services.
  - Spring Boot `management.endpoints.web.exposure.include=*`, `spring.h2.console.enabled=true`.
  - Go `import _ "net/http/pprof"` on the public mux, Node `--inspect=0.0.0.0`, Flask/Werkzeug debugger, Django debug toolbar enabled in prod [added].
  - Services bound to `0.0.0.0` that should be loopback-only. Docker `ports:` publishing internal services.
- **Language hints:**
  - Java: Spring Actuator properties, `@RequestMapping("/debug")`, `request.getRemoteAddr()` checks.
  - Node: `app.use('/debug', …)` before auth middleware, `app.set('trust proxy', true)`.
  - Python: `app.run(debug=True, host='0.0.0.0')`, `DEBUG_TOOLBAR`.
  - PHP: `phpinfo()` pages, Adminer/phpMyAdmin in the web root.
  - Go: `net/http/pprof`, `expvar` on the default mux.
  - C#: `app.MapHealthChecks` with detailed output, Swagger in prod.
  - Ruby: `/rails/info`, `web-console` in production.
- **Pass criteria:**
  - Internal and debug endpoints are absent from production builds, or require authentication/authorization independent of network position.
  - They bind to loopback or a private interface.
  - They do not return secrets.
  - Source-IP trust is used only with a correctly configured trusted proxy.
- **Verify before reporting:**
  - Profile or environment gating (`@Profile("dev")`, `if (env === 'development')`). Check that the prod profile really disables it.
  - Network policies in k8s/compose (in repo or not).
- **Secure pattern:** remove debug endpoints from prod builds. Require auth on management ports (separate port bound to localhost + auth). Never echo secrets. Authenticate service-to-service calls (mTLS or tokens) (L06 DiD: harden "hidden" components too).
- **Insufficient fixes / anti-patterns:**
  - "Only reachable internally" (L06 DiD network example: internal components "don't require much security attention" is the bad decision).
  - Obscure paths (security by obscurity).
- **Rating hints:** secrets disclosed (DB passwords, signing keys) = Critical when combined with a reachable SSRF/XXE, High otherwise. Pure metrics without secrets = Low.
- **Fix constraints (for remediation tasks):** operations may rely on health/metrics. Keep an authenticated or loopback variant. Regression tests: endpoint returns 401/404 in the prod profile and still works in dev/ops with credentials.

### FILE-11 — Process least privilege and file permissions

- **Classification:** Kingdom K3 Security Features (7PK: Least Privilege Violation) / K* Environment · STRIDE E, T · CWE-250, CWE-732, CWE-276 · OWASP A02:2025 (A05:2021) · typically a *flaw* (deployment/design decision).
- **Tier:** P2 — permissions and least privilege, configuration
- **Course:**
  - Lab 2 attack 1: server started with `sudo java …`, so traversal could read/overwrite `/etc/shadow`. Fix: run as an unprivileged user. Lesson: "removing capability ≠ removing vulnerability"; complete fix = least privilege **+** `validateFilename`.
  - L04 P1 s.51-52: OS command injection read `/etc/shadow` → the app ran as root; run the web process with minimal privileges.
  - L06 S06-15/16: least privilege limits damage (Postfix model).
  - L10 R10: "the running web application should only get read access to the web resources on disk and write access to the logs".
  - Exam Q3: example for least privilege = app server gets only minimal file-access privileges in the OS.
  - Exam Q2d: a non-setuid binary runs with the *invoking user's* privileges, so the privilege context decides impact.
  - Lab 8 Ch2 infra: run as non-root in a locked-down container with a read-only FS.
- **Applies when:** always for deployable services. For libraries and CLIs, check the files they create. Shares scope with CFG-07 (process/container user) and CFG-08 (file-system permissions). Report each deployment issue once and cross-reference. FILE-01/04/05 findings cite FILE-11 as the impact multiplier.
- **Look for:**
  - `Dockerfile` without `USER` or with `USER root`/`USER 0`. k8s `runAsUser: 0`, `privileged: true`, `allowPrivilegeEscalation: true`, missing `readOnlyRootFilesystem: true`.
  - systemd units without `User=` or with `User=root`.
  - Run instructions using `sudo java|node|python …`.
  - The app owning/writing its own code or web-root directory, so traversal or upload can replace code (L10 T6).
  - World-writable or world-readable modes: `chmod 777`, `0o777`/`0o666`, `umask(0)`, `setWritable(true, false)`, `setReadable(true, false)`.
  - Private keys/config with `0644`. Setuid bits (`chmod u+s`, `4755`).
  - Privileged ports bound as root without dropping privileges.
- **Language hints:**
  - Java: `Files.createFile(p, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxrwxrwx")))`, `File.setWritable(true, false)`.
  - Node: `fs.writeFile(p, d, {mode: 0o666})`, `fs.chmod(p, 0o777)`, `process.setuid` missing after `listen(80)`.
  - Python: `os.chmod(p, 0o777)`, `os.umask(0)`, `open()` + `os.fchmod`.
  - PHP: `chmod($f, 0777)`, `mkdir($d, 0777, true)`, `umask(0)`.
  - Go: `os.WriteFile(n, d, 0777)`, `os.MkdirAll(d, 0777)`, `os.OpenFile(n, flags, 0666)`.
  - C#: `File.SetUnixFileMode(p, UnixFileMode.OtherWrite | …)`, IIS app pool as `LocalSystem`.
  - Ruby: `File.chmod(0777, p)`, `FileUtils.mkdir_p(d, mode: 0777)`.
- **Pass criteria:**
  - The service runs as a dedicated non-root user with no setuid.
  - Code and web resources are read-only for that user. It can write only to designated data/log/upload directories.
  - Created files use restrictive modes (`0600`/`0640`, dirs `0700`/`0750`). Secrets are readable only by the service user.
- **Verify before reporting:**
  - Where does the real deployment config live? If it is outside the repo, `not_verified`.
  - Base images may set a non-root user (e.g. distroless `nonroot`, official images with `USER node`). Check the base image.
  - Containers with user namespaces may remap root (lower impact, still report).
- **Secure pattern:** `RUN useradd -r app && chown -R root:root /app && chmod -R a-w /app` + `USER app`, writable volume only for uploads/logs. Combine with FILE-01 fixes (both layers, Lab 2).
- **Insufficient fixes / anti-patterns:**
  - Fixing only privileges while leaving the traversal (Lab 2 attack 1).
  - `chmod 777` "to make it work" (L06: violated "because it makes things easier").
- **Rating hints:**
  - Alone: usually Medium (damage multiplier).
  - Combined with traversal, upload or injection findings it raises their impact (root compromise, Critical) and should be referenced from those findings.
  - World-writable code or config files = High (local tampering → code execution).
- **Fix constraints (for remediation tasks):**
  - Ensure the app still binds its port (use >1024 or capabilities like `CAP_NET_BIND_SERVICE`) and can write its data, log and upload dirs. Migrate ownership of existing files.
  - Regression tests: container starts as non-root (`id -u` ≠ 0), upload/log writes still succeed, a write to the code dir fails.

### FILE-12 — Web-root scope, directory listings and data files reachable via file endpoints

- **Classification:** Kingdom K7 Encapsulation / K* Environment · STRIDE I · CWE-548, CWE-530, CWE-538, CWE-552 · OWASP A02:2025 (A05:2021) · typically a *bug* (misconfiguration).
- **Tier:** P2 — listings and web-root scope, ASVS L2
- **Course:**
  - Lab 8 Ch3: a non-existing filename made `load_image.php` return a `scandir()` directory listing. `database.db` and `login.php` sat in the web root. Fix: never return directory listings; store data and source outside the web root.
  - Lab 5.6: vim backup files (`~`, `.swp`) in the web root exposed the PHP source. Fix: "never leave editor backup/old versions in the web root".
  - L04 App s.14: default webapps.
  - L10 T7: reading web resources to find vulnerabilities.
- **Applies when:** the application serves static files or has file-serving code.
  - FILE-12 owns the *serving side*: static-root scope, directory listing, and file endpoints exposing non-public data such as DB files.
  - Leftover editor, backup, swap or source files *as artifacts* are DATA-12. Deployed sample apps and default content are CFG-04. Report such a file once and cross-reference.
- **Look for:**
  - The static root pointing at the project root or a directory containing code, DB files, `.env`, `.git/`, backups (`*.bak`, `*.old`, `*~`, `*.swp`), dumps (`*.sql`, `*.db`, `*.sqlite`), keys (`*.pem`, `*.p12`), logs.
  - Directory listing enabled.
  - Code that lists a directory and returns the listing on "not found" or error.
  - Build artifacts that copy source maps or config into public dirs [added].
  - Static serving without an extension allowlist, so any file type in the root is delivered (ASVS 5.0 13.4.7, L3) [added]: e.g. `express.static` or nginx `location /` serving `.bak`, `.sql`, `.map`, `.env` alongside assets.
- **Language hints:**
  - Java: Tomcat `DefaultServlet` `listings=true`, Spring `spring.web.resources.static-locations=file:./`, `src/main/resources/static` containing data files.
  - Node: `express.static('.')`/`express.static(__dirname)`, `serve-index`.
  - Python: Flask `static_folder='.'`, Django `STATIC_ROOT` = `BASE_DIR`, `python -m http.server` in prod.
  - PHP: `scandir()`/`glob()` output echoed, DB files in `DocumentRoot`, Apache `Options +Indexes`, nginx `autoindex on`.
  - Go: `http.FileServer(http.Dir("."))` (lists directories without `index.html`).
  - C#: `app.UseDirectoryBrowser()`, `UseStaticFiles` with `ServeUnknownFileTypes = true`.
  - Ruby: `public/` containing backups, `config.public_file_server` serving non-public dirs.
- **Pass criteria:**
  - The web root contains only intended public assets.
  - Data, DB, source, config, keys and backups live outside it.
  - Directory listing is off.
  - Not-found produces a generic 404, not a listing.
  - The web tier serves only allowlisted file extensions where practical (ASVS 5.0 13.4.7) [added].
  - Deploy pipelines exclude editor or backup files.
- **Verify before reporting:** check `.gitignore`/`.dockerignore` and build steps to see what actually ships. A file present in the repo's web directory but excluded from the artifact is a lower-rated finding.
- **Secure pattern:** dedicated `public/` dir. Data under `/var/lib/app` (outside the root). Generic 404 handler (see ERR). CI check for `*~`, `*.swp`, `*.bak` in artifacts [added].
- **Insufficient fixes / anti-patterns:** renaming the DB file while it stays in the web root (Lab 8 Ch3). Relying on unguessable filenames (obscurity).
- **Rating hints:** DB/credential/key files downloadable = Critical/High. Source code disclosure = Medium/High (reveals further vulns and the hash scheme, Lab 8 Ch3/Lab 5.6). Listing of harmless assets = Low.
- **Fix constraints (for remediation tasks):** keep public asset URLs stable. Move data files and update config paths. Regression tests: requests for `/.env`, `/database.db`, `/index.php~`, and a directory URL return 404/403, while public assets still load.

### FILE-13 — Serving user-supplied files: Content-Type, Content-Disposition, nosniff, origin isolation

- **Classification:** Kingdom K1 Input Validation and Representation / K7 Encapsulation · STRIDE I, E (script in the app origin → token or session theft) · CWE-79, CWE-434, CWE-116 · OWASP A05:2025 (A03:2021) / A02:2025 (A05:2021) · typically a *bug*.
- **Tier:** P2 — serving headers, ASVS L2
- **Course:**
  - Lab 4.6: users posted SVGs containing `<script>` that ran when rendered (stored XSS). Fix: sanitize SVG, or serve user images from a sandboxed origin, as attachments, or with a restrictive CSP.
  - Lab 8 Ch1: a JSON endpoint served as `text/html` executed embedded script. "The root cause is the wrong Content-Type, not missing output encoding"; add `X-Content-Type-Options: nosniff`.
- **Applies when:** user-uploaded or user-influenced files are served back (downloads, avatars, attachments, previews, exports).
  - FILE-13 owns the file-delivery implementation: server-chosen type, disposition, download-name encoding, storage origin.
  - The XSS impact of active content served inline is XSS-12. The site-wide `nosniff` baseline is WEB-14.
  - If those modules run, report the XSS once under XSS-12 and reference FILE-13 for the delivery fix.
- **Look for:**
  - Content-Type taken from the stored client-declared type or the user-controlled extension. Missing Content-Type. Sniffing allowed (no `nosniff`).
  - `inline` delivery of HTML, SVG, XML, XHTML or PDF from the main application origin.
  - `Content-Disposition` filename built from the user's original name without encoding, which allows header injection via CR/LF or `"` (CRLF in headers itself → INJ/header module).
  - User files served from the same origin as authenticated pages with tokens in cookies or `localStorage`.
- **Language hints:**
  - Java: `response.setContentType(file.getContentType())` (stored client value), `ResponseEntity.ok().contentType(MediaType.parseMediaType(stored))`. Safe: `ContentDisposition.attachment().filename(name, UTF_8)`, explicit allowlisted type.
  - Node: `res.type(userExt)`, `res.sendFile` (type from extension). Safe: `res.attachment(name)`/`res.download`, `helmet.noSniff()`.
  - Python: Flask `send_file(p, mimetype=stored_type)`. Safe: `as_attachment=True, download_name=…`; Django `FileResponse(f, as_attachment=True)`.
  - PHP: `header('Content-Type: ' . $row['mime']); readfile($p);`. Safe: `header('Content-Disposition: attachment; filename*=UTF-8\'\'' . rawurlencode($n))`.
  - Go: `http.ServeContent` sniffs when the extension is unknown. Set `Content-Type` and `X-Content-Type-Options: nosniff` explicitly.
  - C#: `PhysicalFile(path, storedType)`. Safe: `File(stream, "application/octet-stream", downloadName)`.
  - Ruby: `send_file(p, type: stored, disposition: 'inline')`. `send_file`/`send_data` default to `attachment` (good).
- **Pass criteria:**
  - The server sets the Content-Type from its own allowlist mapping.
  - `X-Content-Type-Options: nosniff` is present.
  - Active types (HTML/SVG/XML) are rejected, sanitized, or served as `attachment` or from a separate cookieless origin (optionally with `Content-Security-Policy: sandbox`) [added].
  - Download names are RFC 6266/5987-encoded.
- **Verify before reporting:** is the content only ever served as an image tag source (`<img src>` does not execute SVG scripts)? Direct navigation to the file URL is still possible, so check the route. CDN or bucket configs may set headers outside the repo.
- **Secure pattern:** download controller → look up the file by ID (FILE-01) → authorize (access-control module) → `Content-Type` from allowlist → `Content-Disposition: attachment` unless the type is in an inline-safe list (png/jpeg/gif/pdf) → `nosniff`.
- **Insufficient fixes / anti-patterns:** blocking `<script>` in SVG only (event handlers `onload` still run, Lab 4.7 lesson). Client-side sanitization. Trusting the stored MIME from upload time.
- **Rating hints:** stored XSS in the app origin, reachable by other users = High (token theft, Lab 4.6). Isolated origin or attachment-only = Low.
- **Fix constraints (for remediation tasks):** images must still display inline. Downloads keep their original filename. Regression tests: SVG with script served as attachment or from the sandbox origin; HTML upload not rendered inline; PNG still inline; `nosniff` present.

### FILE-14 — Upload and file-write size, count and quota limits

- **Classification:** Kingdom K6 Code Quality (memory/resource exhaustion, L03/s17) / K1 · STRIDE D · CWE-400, CWE-770, CWE-789 · OWASP A06:2025 (A04:2021) · typically a *bug*.
- **Tier:** P1 — size limits ASVS L1, quick config check
- **Course:**
  - Lab 2 attack 4: PUT body line read unbounded → `OutOfMemoryError`.
  - Lab 2 attack 5: unlimited lines appended to a `StringBuilder` until `DONE`.
  - Fix: cap line length (1000) and line count (1000); "bounds are arbitrary but **some** upper bound must be enforced". Raising `-Xmx` is a **poor** fix.
  - L03/s17: filling a buffer until the JVM's memory is exhausted.
- **Applies when:** the application stores uploaded or client-provided content in files or memory (uploads, PUT bodies, imports, chunk assembly). General request, field and line length bounds are VAL-05. FILE-14 covers upload, file-write and storage caps.
- **Look for:**
  - Multipart or body parsers without size limits, or limits set to unlimited (`-1`).
  - Whole-file reads into memory (`readAllBytes`, `file.read()`, `Buffer.concat`) of user files.
  - Chunk assembly without a total cap.
  - No per-user quota or file count.
  - Images processed without pixel-dimension limits (decompression/pixel-flood) [added].
  - Limits enforced only in the client (`maxFileSize` in PLUpload/JS).
- **Language hints:**
  - Java: Spring `spring.servlet.multipart.max-file-size` (default 1MB) / `max-request-size` (default 10MB), `-1` = unlimited. Commons FileUpload `setFileSizeMax/setSizeMax/setFileCountMax`.
  - Node: multer `limits: { fileSize, files }` (default unlimited), busboy `limits`, `express.json({limit})`, `express.raw({limit})`.
  - Python: Flask `MAX_CONTENT_LENGTH` (default `None`). Django `DATA_UPLOAD_MAX_MEMORY_SIZE` excludes file data, so cap files at the proxy or in a custom handler.
  - PHP: `upload_max_filesize`, `post_max_size`, `max_file_uploads`.
  - Go: `http.MaxBytesReader(w, r.Body, n)`. `r.ParseMultipartForm(maxMemory)` only sets the in-memory threshold; the rest spills to disk unbounded [added].
  - C#: Kestrel `MaxRequestBodySize`, `[RequestSizeLimit]`, `FormOptions.MultipartBodyLengthLimit`.
  - Ruby: Rack has no default cap. Proxy `client_max_body_size` (nginx default 1m).
- **Pass criteria:** server-side caps on request size, per-file size, file count and (where storage is shared) per-user quota. Streaming to disk instead of buffering. Image dimension checks before decoding.
- **Verify before reporting:** a reverse-proxy cap in the repo (nginx `client_max_body_size`, ingress annotations) counts. If the proxy is not visible, mark `partial` and say so. Authentication requirements lower likelihood.
- **Secure pattern:** proxy cap + framework cap + business cap (e.g. `fileSize: 10*1024*1024, files: 5`) + per-user quota + streaming. Input-length bounds in general are covered by VAL.
- **Insufficient fixes / anti-patterns:**
  - Increasing heap or disk (`-Xmx10G`, Lab 2: the attacker just sends more).
  - Client-side size checks.
  - Caps on the first read but not on others (Lab 2: "close all paths").
- **Rating hints:** unauthenticated memory exhaustion that crashes a single-process server = High (availability, Lab 2). Disk filling with authentication = Medium. Exam Q1b: fix confidentiality/integrity issues before pure DoS.
- **Fix constraints (for remediation tasks):** set limits above the largest legitimate file (ask or measure). Return 413 with a clear message. Regression tests: file just under the limit accepted, just over it rejected with 413, many-files request rejected.

### FILE-15 — Archive extraction: zip slip, symlink entries, decompression bombs [added]

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, E, D · CWE-22, CWE-23, CWE-61, CWE-409 · OWASP A01:2025 (A01:2021) / A08:2025 (A08:2021) · typically a *bug*.
- **Tier:** P2 — archive handling ASVS L2/L3
- **Course:** not taught explicitly [added]. It is the archive-entry-name variant of FILE-01. L03 K1 detection lists "zip-extraction entry names" as a path source (extract [added]). Lab 2's unbounded-input lesson applies to decompression size.
- **Applies when:** the application extracts ZIP/TAR/JAR/7z/RAR archives that come from users or third parties (imports, theme/plugin upload, backups, document formats such as DOCX/XLSX processed by unzipping).
- **Look for:**
  - Extraction loops writing `dest + entry.getName()` without a canonical containment check (`../`, absolute names, drive letters).
  - Symlink or hardlink entries extracted and later written through.
  - No limits on total uncompressed size, entry count or compression ratio. Trusting the declared entry size (`ZipEntry.getSize()` may be `-1` or false).
  - Nested archives extracted recursively without depth limits.
  - No entry-count cap checked *before* extraction (central directory size), and no type check of archive members (an allowed `.zip` carrying `.jsp`/`.php`/`.html` members that land in a served directory; ASVS 5.0 5.2.2, 5.2.3) [added].
- **Language hints:**
  - Java: `ZipInputStream.getNextEntry()` + `new File(destDir, entry.getName())`, Commons Compress `TarArchiveEntry.isSymbolicLink()`. Safe: `f.getCanonicalPath().startsWith(destCanon + File.separator)`.
  - Node: `adm-zip` `extractAllTo` (old versions), `unzipper`/`yauzl` with manual writes, `tar`/`tar-fs` (check versions and `filter`).
  - Python: `tarfile.extractall()` is unsafe unless `filter='data'` (3.12+, default from 3.14). `zipfile.extract/extractall` strip `..` and absolute prefixes (usually safe); manual `open(os.path.join(dest, info.filename), 'wb')` is not.
  - PHP: manual loops over `ZipArchive::getNameIndex()` writing `$dest . $name`, `PharData::extractTo`.
  - Go: `archive/zip`/`archive/tar` with `filepath.Join(dest, f.Name)`. Use `filepath.IsLocal(f.Name)` or `os.Root`. `GODEBUG=zipinsecurepath=0` makes readers reject insecure names.
  - C#: manual `Path.Combine(dest, entry.FullName)` + `entry.ExtractToFile` (unsafe). `ZipFile.ExtractToDirectory` validates the destination.
  - Ruby: rubyzip `entry.extract(File.join(dest, entry.name))` (old versions), `Gem::Package::TarReader` manual writes.
- **Pass criteria:** every entry path validated with FILE-03 semantics. Links skipped or confined. Limits on total bytes written (counted while streaming), entry count (checked before extraction), ratio and nesting depth. Member types checked against the same allowlist as direct uploads [added].
- **Verify before reporting:** library version and default behaviour (several libraries were fixed after the 2018 "Zip Slip" disclosure). Whether archives come only from trusted sources (signed vendor packages).
- **Secure pattern:**
  ```java
  File out = new File(dest, e.getName());
  if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) throw new IOException("bad entry");
  ```
  Count bytes while copying and abort above the cap.
- **Insufficient fixes / anti-patterns:** checking `entry.getName().contains("..")` only (misses absolute names and symlinks). Trusting declared sizes.
- **Rating hints:** writes outside the target (code/config overwrite) = Critical/High. Bombs = Medium (availability).
- **Fix constraints (for remediation tasks):** legitimate archives with subdirectories must still extract. Regression tests: an entry `../../evil`, an absolute entry, a symlink entry and a 42.zip-style bomb are rejected; a normal nested archive extracts.

### FILE-16 — Server-side document and media renderers isolated and restricted [added]

- **Classification:** Kingdom K2 API Abuse / K* Environment · STRIDE I, E, D · CWE-918, CWE-22, CWE-400, CWE-611 · OWASP A01:2025 (A10:2021) / A02:2025 (A05:2021) · typically a *flaw* (renderer placed in the web process by design), a *bug* for a missing engine option.
- **Tier:** P2 — HTML-to-PDF SSRF and LFI are common finds but need engine knowledge
- **Course:** not taught directly [added]. The course shows converters and parsers as SSRF/file-read sinks (Lab 3.4/3.5 XXE, Lab 5.5 image fetch) and least privilege as damage limiter (Lab 2, L10 R10). Sources: OWASP Server-Side Document and Media Rendering Cheat Sheet; ASVS 5.0 5.2.2, 5.2.6, 15.2.5 (L3).
- **Applies when:** the server renders, converts or thumbnails user-influenced content: HTML/Markdown to PDF or image, screenshots of user URLs or HTML, image or video transcoding, office-document conversion.
- **Look for:**
  - HTML-to-PDF or screenshots of user-influenced content: wkhtmltopdf (archived, unmaintained) without `--disable-local-file-access` and `--disable-javascript`; Puppeteer/Playwright `setContent(userHtml)`/`goto(userUrl)` without request interception that blocks `file:` and internal hosts, launched with `--no-sandbox`, or with one browser context reused across users; WeasyPrint without a restrictive custom `url_fetcher`.
  - ImageMagick without a restrictive `policy.xml` (MSL, URL, EPHEMERAL, PS/EPS/PDF/XPS coders, delegates) or without a pinned input format (`png:in`); Ghostscript with `-dNOSAFER`.
  - FFmpeg on uploads without an explicit input format (`-f`) and `-protocol_whitelist`/`-format_whitelist`: HLS or concat playlists can then read `file://` or internal URLs.
  - LibreOffice/unoconv with network access or a shared profile (no per-job `-env:UserInstallation`).
  - Renderer running inside the web process or with secrets in its environment; no wall-clock, CPU, memory, page or output caps; no kill of the whole process tree on timeout.
- **Language hints:** Node `puppeteer.launch({ args: ['--no-sandbox'] })`, `page.setRequestInterception(true)` (good when it aborts `file:`/internal URLs), `html-pdf`/`wkhtmltopdf` wrappers · Python `pdfkit.from_string(html, options={…})`, `weasyprint.HTML(string=…, url_fetcher=…)`, `subprocess.run(["ffmpeg", "-i", path, …])`, Wand/ImageMagick · Java `openhtmltopdf`/Flying Saucer with a custom `UserAgentCallback`, `ProcessBuilder("soffice", …)` · PHP Dompdf `isRemoteEnabled`/`chroot` options, `Imagick` · Go `chromedp`, `exec.Command("ffmpeg", …)` · C# `PuppeteerSharp`, `DinkToPdf` · Ruby `wicked_pdf`/`grover`, `MiniMagick`.
- **Pass criteria:** the renderer runs in an isolated, unprivileged, secret-free worker or container with network egress denied or allowlisted; file access and JavaScript are off unless needed; the input format is explicit; time, CPU, memory, page and output caps exist; the engine is maintained.
- **Verify before reporting:**
  - Is the rendered content really user-influenced (user HTML, Markdown with raw HTML, user URLs, uploaded media)? Templates filled only with escaped values from trusted fields lower the risk.
  - Engine defaults by version (Dompdf `isRemoteEnabled` false by default; Puppeteer sandbox on unless disabled).
  - Sandboxing or egress policies outside the repo: `not_verified` for that layer.
  - Report once: a concrete SSRF through the renderer is FILE-07/08 with a reference here; this check owns the missing isolation and engine settings.
- **Secure pattern:** a separate renderer worker (own container, no secrets, read-only FS, egress blocked), engine flags that disable local file access and scripts, request interception that allows only `data:` or a fixed asset origin, explicit input formats, a restrictive ImageMagick `policy.xml`, per-job profiles and temp dirs, and hard timeouts that kill the process group.
- **Insufficient fixes / anti-patterns:**
  - Sanitising the HTML with a denylist (`<iframe>` stripped, `<link>`, CSS `url()` and `<object>` remain).
  - Blocking `file://` only in the user URL while embedded resources still load.
  - `--no-sandbox` "because it runs in Docker".
  - Timeouts on the API call but not on the child process.
- **Rating hints:** local file read or cloud-metadata access through the renderer: **High/Critical** (keys, credentials). Resource exhaustion only: **Medium**. Renderer with secrets in its environment raises impact.
- **Fix constraints (for remediation tasks):**
  - Legitimate assets (fonts, logos, stylesheets) must still load: serve them from an allowlisted origin or embed them.
  - Keep output format and quality.
  - Regression: a document with `<iframe src="file:///etc/passwd">`, `<img src="http://169.254.169.254/">` and an HLS playlist pointing to `file://` renders without that content; a normal document renders unchanged; a 10-minute render is killed at the cap.

## Course lessons & pitfalls (quick reference)
- **Decode first, then validate.** Decode once, centrally, at the boundary. Validating `..%2F` before `urlDecode` revived the traversal (Lab 2 attack 7). Best of all, don't decode at all (L08 v06).
- **Whitelist filenames with an anchored regex** and reject on mismatch, in **every** file handler (Lab 2 `^[a-zA-Z0-9_+=$%?.,:]{1,100}$` without `/`; L04 P1 s.52: letters, maybe digits, one dot, ≤ 25 chars). Blacklisting `../` fails (Lab 8 Ch3).
- **Validate after canonicalization.** Compare the canonical path to the canonical base with a separator-aware check. Watch for `join` functions that drop the base on absolute input.
- **Least privilege limits damage but does not fix the bug.** Lab 2 attack 1 (root → `/etc/shadow`) needs both fixes: non-root *and* `validateFilename`. Exam Q3 uses "minimal file-access privileges" as the least-privilege example.
- **Close every path to the same goal.** Fix both `serveFile` and `storeFile`, and every unbounded read (Lab 2 attacks 3–5).
- **Chains matter.** Lab 1.1 combined an info leak with traversal. Lab 8 Ch3 went traversal → DB dump → offline cracking. Lab 8 Ch5 went upload traversal → JSP shell. Report the chain, not just the link.
- **The upload filename and every other upload field is attacker data.** Generate server-side names, store outside executing contexts, and remove sample apps such as Tomcat `examples` (Lab 8 Ch5; L04 App s.14).
- **Never answer "not found" with a directory listing.** Keep DB files, source and editor backups out of the web root (Lab 8 Ch3, Lab 5.6).
- **SSRF can come through different sinks**, via XXE (Lab 3.5) and via URL fetch (Lab 5.5). One parser misconfiguration gave both file read and SSRF.
- **Internal endpoints that trust network position turn SSRF critical** (Lab 3.5 debug endpoint leaked the DB password and the JWT key). Harden "hidden" components too (L06 DiD).
- **The content type is the root cause** when stored data executes in the browser (Lab 8 Ch1). Serve user files with explicit types, `nosniff`, and as attachments (Lab 4.6 SVG).
- **Avoid direct file and OS access from web code where possible** (L10 R9). Give the app read-only access to its resources and write access only to logs and data dirs (L10 R10).
- **A larger heap is not a fix for unbounded input** (Lab 2 `-Xmx`). Enforce some upper bound on size and count.

## Boundaries
- **FILE-16** owns isolation and configuration of server-side renderers and converters (HTML→PDF, ImageMagick, FFmpeg, LibreOffice). SSRF sinks stay in FILE-07/08, schemes in FILE-09, upload type policy in FILE-05.
- **RACE-07** owns insecure temporary files (predictable names, permissions, symlink following); FILE only references it.
- **INJ:** XML parser configuration (DTD/external-entity features) and OS command injection through shell-based file operations (`cat`, `du`; Lab 2 attack 8). SSTI from template expressions also belongs there. FILE records only the file-read/SSRF consequence and URL-reaching sinks.
- **VAL:**
  - The generic decode-before-validate ordering is VAL-03. FILE-02 is the path-sink instance.
  - General input length, charset and range bounds are VAL-05/VAL-13. FILE covers filename allowlists and upload/file-write size caps (FILE-14).
- **RACE:** TOCTOU races between checking and using a file are RACE-06. Temp-file creation is owned by RACE-07.
- **MEM:** memory corruption in native file parsers (C/C++).
- **ERR:** error messages leaking paths, and file-not-found vs permission-denied oracles (ERR-02, ERR-10).
- **AUTHZ:**
  - Authorization to a specific legitimate file object is AUTHZ-01 (IDOR such as `file=salary_list.docx` within the allowed directory). FILE only ensures names cannot escape the intended location.
  - Debug and admin interfaces on the public listener are AUTHZ-14. FILE-10 covers internal-only services.
  - DB-account least privilege is AUTHZ-16. OS process and file privileges are FILE-11.
- **DATA:** leftover backup, swap and source artifacts are DATA-12. Secret content of diagnostic endpoints is DATA-15. Secrets inside the repository are DATA-01..05.
- **XSS:** rendering of user content inside HTML pages, and the XSS impact of inline active uploads (XSS-12). FILE-13 covers the delivery implementation.
- **WEB:** site-wide headers, including the `nosniff` baseline (WEB-14), and open redirects. CRLF injection in response headers, including `Content-Disposition`, belongs to INJ.
- **Deserialization (INJ/DESER):** deserialization via `phar://` or archive metadata.
- **CFG:**
  - General server hardening and vulnerable library versions (e.g. archive and image libraries, CFG-12).
  - Overlaps: process/container user and file permissions are CFG-07/08 (shared with FILE-11); sample apps and default content are CFG-04; management-endpoint toggles are CFG-05.
