---
language: Python
aliases: [py, pyi, pyw, ipynb, requirements.txt, pyproject.toml, setup.py, setup.cfg, Pipfile, poetry.lock, uv.lock]
frameworks: [Django, Django REST Framework, Flask, Jinja2, FastAPI, Starlette, Pydantic, SQLAlchemy, Celery, requests, httpx, cryptography]
---

# Python - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

Baseline (late 2026): Python 3.11–3.14 (3.10 EOL Oct 2026); Django 5.2 LTS / 6.x (4.2 LTS EOL Apr 2026); DRF 3.15+; Flask 3.1 /
Werkzeug 3.1; FastAPI with Pydantic v2; SQLAlchemy 2.0. Type hints are not enforced at runtime, except by Pydantic/FastAPI.
Notation: `dangerous → safe (note)`.

## Conventions & tooling
- Manifests:
  - `pyproject.toml` (`[project]`, `[tool.poetry]`, `[tool.uv]`, `[tool.pytest.ini_options]`, `[tool.ruff]`).
  - `requirements*.txt`, `setup.py`/`setup.cfg`, `Pipfile(.lock)`, `poetry.lock`, `uv.lock`.
  - `tox.ini`, `noxfile.py`, `pytest.ini`, `Makefile`.
- Test commands: `pytest -q` / `python -m pytest`, `uv run pytest`, `poetry run pytest`, `tox -e py`, `nox`. Django: `python manage.py test` (or pytest-django). Lint: `ruff check`, `mypy`.
- Layout:
  - Django: `manage.py`, `<proj>/settings.py` or `settings/{base,prod}.py`, `urls.py`, `views.py`, `models.py`, `forms.py`, `serializers.py` (DRF), `templates/`, `middleware.py`.
  - Flask: `app.py` or a `create_app()` factory, blueprints, `app.config.from_*`, `templates/`.
  - FastAPI: `main.py` (`FastAPI()`), `routers/`, `dependencies.py`, `schemas.py`, settings via `pydantic-settings`.
- Security config lives in: Django `settings*.py` (`MIDDLEWARE`, `SECURE_*`, `SESSION_*`, `CSRF_*`, `REST_FRAMEWORK`), Flask `app.config`/`config.py`, FastAPI middleware (`add_middleware`) and dependencies, `.env` files.
- Offline security tools (use only if installed; never install):
  - `bandit -r <pkg> -ll`, or `ruff check --select S` (flake8-bandit rules).
  - `python manage.py check --deploy` (Django deployment checklist).
  - `semgrep --config p/python|p/django|p/flask` (registry; offline: local rules).
- Dependency audit: `pip-audit -r requirements.txt` or `pip-audit` in the env (needs the vuln DB over the network), `osv-scanner scan source -r .`.
- Useful bandit IDs: B102 exec, B105 hardcoded password, B201 flask debug, B301 pickle, B307 eval, B311 random, B324 weak hash, B501 verify=False, B506 yaml.load, B602 shell=True, B608 SQL string, B610/B611 Django extra/RawSQL, B701 jinja2 autoescape off, B703 mark_safe.

## Sources (untrusted input)
- Django: `request.GET/POST/FILES/COOKIES/META/headers/body`, URL kwargs. DRF: `request.data`, `request.query_params`, `self.kwargs`.
- Flask: `request.args/form/values/json/get_json()/files/cookies/headers/data/view_args`.
- FastAPI: path/query/body parameters, `Header()`, `Cookie()`, `Form()`, `UploadFile`, raw `Request`, WebSocket messages.
- Spoofable values:
  - `request.get_host()`: Host header, guarded by `ALLOWED_HOSTS`.
  - `HTTP_X_FORWARDED_FOR`, `request.remote_addr`.
  - `SECURE_PROXY_SSL_HEADER`-derived scheme.
- Other: `sys.argv`, `os.environ`, `input()`, files and uploads, Celery task args, queue messages, pickled/cached blobs, DB reads (second order), Jupyter inputs.

## Input validation
- Missing validation → schemas at the boundary:
  - Django `Form`/`ModelForm` with `is_valid()` + `cleaned_data` (validators `RegexValidator`, `MaxLengthValidator`).
  - DRF `serializer.is_valid(raise_exception=True)`.
  - Pydantic v2 models (`Field(max_length=, pattern=)`, `conint`, `model_config = ConfigDict(extra='forbid')`); FastAPI validates typed parameters automatically.
  - Flask: WTForms/Flask-WTF, marshmallow or Pydantic.
- Regex: `re.match` anchors only at the start, and `$` matches before a trailing `\n` → `re.fullmatch(...)` or `\A...\Z`.
- Coercion pitfalls: `int()` accepts `"1_000"`, whitespace and Unicode digits; `float()` accepts `nan`/`inf` → strict types/validators.
- ReDoS: nested quantifiers on input → bounded input length, simpler patterns.
- Normalize before validating: `unicodedata.normalize('NFKC', s)`, `urllib.parse.unquote` → validate after decoding, never decode after validating.
- `assert` used for validation/authorization is stripped by `python -O` → explicit `if ...: raise`.
- Mass assignment:
  - `ModelForm`/DRF `ModelSerializer` with `fields = '__all__'` or `exclude` → explicit `fields`, plus `read_only_fields` (`is_staff`, `owner`, `role`).
  - `Model(**request.json)`, `obj.__dict__.update(data)`, `setattr` loops → separate input schemas.
- Grep: `request\.(GET|POST|data|args|form|json|values)|fields\s*=\s*['"]__all__|exclude\s*=|re\.match\(|is_valid\(|\*\*request\.|__dict__\.update|assert `

## SQL / NoSQL
- DB-API query text built with `%`, f-strings, `.format`, or `+` (`cursor.execute(f"... {x}")`) → `cursor.execute("... WHERE id = %s", (x,))` (paramstyle per driver: `%s` psycopg/MySQLdb/PyMySQL, `?` sqlite3, `:name`). Identifiers → psycopg `sql.SQL(...).format(sql.Identifier(col))` or an allowlist. Flag `executescript(user)`.
- Django ORM raw SQL:
  - `Model.objects.raw(f"...")` → `raw("... %s", [x])`.
  - `.extra(where=[...])`, `RawSQL(concat)` → ORM expressions, or `RawSQL("... %s", (x,))`.
  - `connection.cursor().execute(concat)` → parameters.
  - Never quote placeholders yourself (`'%s'`).
- Django field/lookup injection:
  - `filter(**request.GET.dict())`, `order_by(request.GET['sort'])`, `values(*user_fields)`, user-built `Q(**d)` → allowlist field names. Otherwise lookups like `password__startswith` leak data.
  - Several 2024–2025 Django CVEs came via `**kwargs` (`FilteredRelation` aliases CVE-2025-57833, `_connector` CVE-2025-64459, JSONField keys CVE-2024-42005) → stay patched.
- SQLAlchemy:
  - `session.execute(text(f"... {x}"))`, `text("..." + x)` → `text("... WHERE id = :id")` with `{"id": x}` / `.bindparams(id=x)`.
  - `literal_column(x)`, `.order_by(text(x))`, `.filter(text(x))` with input → `select(User).where(User.id == x)`; `getattr(Model, user_field)` → allowlist.
- pandas `read_sql(f"...")` → `params=`. Peewee `SQL()`, Tortoise `RawSQL` → parameters.
- MongoDB (pymongo/motor): `find({"user": data["user"]})` with dicts → operator injection (`{"$ne": ""}`) → enforce `str` (Pydantic `StrictStr`). Flag `$where`/`$function` with user JS; escape user regex (`re.escape`).
- LDAP: `ldap3` filter concatenation → `escape_filter_chars`. lxml `xpath(f"...")` → `xpath("//u[@n=$n]", n=x)`.
- Least-privilege DB user: the runtime account has no DDL; run migrations with a separate account where feasible.
- Grep: `execute\(\s*f["']|execute\([^,)]*(%|\.format\(|\+)|\.raw\(|\.extra\(|RawSQL\(|text\(\s*f["']|text\([^)]*\+|literal_column|order_by\(\s*request|filter\(\*\*|read_sql\(\s*f`

## OS command execution
- `os.system(x)`, `os.popen`, `subprocess.*(..., shell=True)`, `subprocess.getoutput/getstatusoutput` (use a shell), `asyncio.create_subprocess_shell`, `pty.spawn` → `subprocess.run(["tool", "--", arg], shell=False, check=True, timeout=30)` with a fixed executable and allowlisted args.
- When a shell is unavoidable, quote with `shlex.quote` (POSIX only). `shlex.split(user_str)` lets users add args.
- Option injection (args starting with `-`) → `--` separator. `os.exec*`/`os.spawn*` with user paths → fixed paths.
- Wrappers: Fabric/Invoke `c.run(f"...")`, Paramiko `exec_command(f"...")`, `sh`/`plumbum` → argument lists and quoting.
- Grep: `os\.system|os\.popen|shell\s*=\s*True|getoutput|getstatusoutput|create_subprocess_shell|exec_command\(|\.run\(\s*f["']`

## Code evaluation / expression languages / templates (SSTI)
- `eval`, `exec`, `compile` on input → `ast.literal_eval` for literals, a dispatch dict for operations. `__import__(user)`, `importlib.import_module(user)`, `getattr(obj, user)(...)` → allowlist.
- Jinja2 SSTI: Flask `render_template_string(user_input)`, `Environment().from_string(user)`, `Template(user)` → `render_template("file.html", var=x)`.
- If users must author templates: `jinja2.sandbox.SandboxedEnvironment`, kept patched (≥ 3.1.6, `|attr` sandbox bypass CVE-2025-27516); prefer logic-less formats.
- Other template engines: Mako `Template(user)` has no sandbox → never. Django `Template(user_string).render(ctx)` → fixed templates (leaks context data).
- Format-string injection: `user_fmt.format(obj=obj)` or `.format_map` with user formats can reach `obj.__init__.__globals__` (secrets) → fixed format strings, or `string.Template`.
- Hidden `eval`: `pandas.eval`/`DataFrame.query(user)`, `numexpr.evaluate`, `sympy.sympify(user)` → avoid with input.
- Grep: `\beval\(|\bexec\(|compile\(|__import__|import_module\(|render_template_string|from_string\(|Template\(|SandboxedEnvironment|\.format\(\*\*|format_map|sympify|\.query\(`

## Deserialization
- Pickle-family loaders on untrusted data → JSON/msgpack + schema; `safetensors` for ML weights. HMAC-signing pickles between trusted components is still discouraged. Loaders:
  - `pickle.load(s)`, `_pickle`, `dill`, `shelve`, `jsonpickle.decode`, `marshal.loads`.
  - `joblib.load`, `pandas.read_pickle`, `numpy.load(..., allow_pickle=True)`.
  - `torch.load(..., weights_only=False)` (default True since PyTorch 2.6).
- PyYAML: `yaml.load(x, Loader=yaml.Loader|UnsafeLoader|FullLoader)`, `yaml.unsafe_load`, `yaml.load_all` (PyYAML ≥ 6 requires `Loader`) → `yaml.safe_load` / `Loader=yaml.SafeLoader` (CSafeLoader).
- ruamel `YAML(typ='unsafe')` → `typ='safe'` (`'rt'` is safe).
- Django: `PickleSerializer` sessions (removed in 5.0) + leaked `SECRET_KEY` = RCE → `JSONSerializer`. `signing.loads` uses JSON.
- Flask's session is signed JSON (itsdangerous): readable by the client, not encrypted.
- Celery `accept_content`/`task_serializer = 'pickle'` → `'json'`.
- Grep: `pickle\.|cPickle|dill\.|jsonpickle|marshal\.loads|shelve\.|joblib\.load|read_pickle|allow_pickle\s*=\s*True|torch\.load|yaml\.load\(|unsafe_load|FullLoader|typ=['"]unsafe|PickleSerializer|accept_content`

## XML parsing (XXE)
- stdlib `xml.etree.ElementTree`, `minidom`, `xml.sax`, `pulldom`, `xmlrpc`: since 3.7.1 they don't resolve external entities by default, but entity expansion (billion laughs) depends on the expat version → `defusedxml` (`defusedxml.ElementTree.fromstring`, `defusedxml.minidom`, `defusedxml.sax`).
- `xml.sax` with `feature_external_ges` set to True → False.
- lxml: lxml ≥ 5 defaults `resolve_entities='internal'`; older versions resolve external entities. Hardened parser: `etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)`; avoid `etree.parse(user_url)`.
- `etree.XSLT(user_xslt)` → never (file read/write, network).
- `xmltodict` keeps `disable_entities=True` (default). SAML libraries (`python3-saml`, `pysaml2`) → current versions.
- Grep: `xml\.etree|minidom|xml\.sax|pulldom|lxml|etree\.(parse|fromstring|XMLParser|XSLT)|resolve_entities|feature_external_ges|xmltodict|defusedxml`

## Output encoding / XSS
- Django templates autoescape. Raw output → escaped variants:
  - `|safe`, `{% autoescape off %}`, `mark_safe(user)`, `SafeString(...)`, `mark_safe(f"<b>{x}</b>")` → `format_html("<b>{}</b>", x)` (escapes args) / `format_html_join`.
  - Data in JS: `<script>var d = "{{ x }}"</script>` → `{{ data|json_script:"id" }}`.
  - Always quote attributes (`href="{{ url }}"`); `javascript:` URLs need a scheme check.
- Jinja2:
  - Plain `jinja2.Environment()` has `autoescape=False` → `Environment(autoescape=select_autoescape())`.
  - Flask autoescapes `.html/.htm/.xml/.xhtml/.svg`; other extensions don't.
  - Flag `|safe`, `Markup(user)`, `{% autoescape false %}` → `markupsafe.escape`.
- FastAPI/Starlette: `HTMLResponse(f"<p>{q}</p>")` → `Jinja2Templates` (autoescape on) or `html.escape(q, quote=True)`.
- Django: `HttpResponse(user_input)` (text/html by default) → template or `JsonResponse`.
- Rich text: `bleach` (deprecated) → `nh3.clean(html)`. Markdown (`markdown.markdown(user)` passes raw HTML through) → sanitize with `nh3`.
- Open redirect: `redirect(request.GET["next"])` / Flask `redirect(request.args["next"])` → Django `url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}, require_https=True)`; Flask: allow only relative paths (`urlsplit(u).netloc == ''`, no leading `//` or `\`).
- Grep: `\|\s*safe|mark_safe|SafeString|autoescape\s*(off|false|=\s*False)|Markup\(|HTMLResponse\(\s*f|HttpResponse\(\s*(f|request)|redirect\(\s*request|bleach`

## Files & paths (traversal, upload)
- `open(os.path.join(BASE, user))`: `os.path.join` drops `BASE` when the second argument is absolute.
  - Fix: `p = (BASE / name).resolve(); if not p.is_relative_to(BASE.resolve()): abort`, or `os.path.realpath` + `os.path.commonpath`.
  - Helpers: `werkzeug.utils.secure_filename`, Flask `send_from_directory(dir, name)` (uses `safe_join`) instead of `send_file(user_path)`, `django.utils._os.safe_join`.
  - Django: storage API instead of `FileResponse(open(user_path, 'rb'))`.
- Archives:
  - `tarfile.extractall()` without a filter → `extractall(path, filter='data')` (3.12+, default in 3.14); keep Python patched (2025 filter-bypass CVEs).
  - `zipfile.extractall` sanitizes names, but bombs remain → cap sizes and counts. `shutil.unpack_archive(..., filter='data')`.
- Uploads:
  - Django `FileField` `upload_to` callable + random names; limits `DATA_UPLOAD_MAX_MEMORY_SIZE`, `DATA_UPLOAD_MAX_NUMBER_FIELDS`, `DATA_UPLOAD_MAX_NUMBER_FILES`.
  - Flask `MAX_CONTENT_LENGTH` (default unlimited); Starlette `request.form(max_files=, max_fields=)`.
  - Detect type with `python-magic`/`filetype`; Pillow `Image.MAX_IMAGE_PIXELS` (decompression bomb).
  - Store under `MEDIA_ROOT`, outside code, never executable; serve from a separate domain or as attachment.
- `tempfile.mktemp()` (race) → `NamedTemporaryFile`/`mkstemp`. `os.chmod(p, 0o777)`, world-writable dirs → least permissions.
- Grep: `open\(|os\.path\.join|send_file\(|FileResponse|extractall|unpack_archive|ZipFile|secure_filename|mktemp\(|chmod\(.*0o?7`

## Outbound requests (SSRF)
- User-controlled URLs in `requests.get(url)`, `httpx`, `aiohttp`, `urllib3`, `pycurl`, or `urllib.request.urlopen(url)` (also opens `file://`):
  - Allowlist scheme + host.
  - Resolve with `socket.getaddrinfo`, reject `ipaddress.ip_address(a).is_private|is_loopback|is_link_local|is_reserved|is_multicast` (+ `169.254.169.254`), and connect to the vetted IP (custom transport/adapter).
  - Disable redirects (`allow_redirects=False`; requests follows them by default, httpx doesn't).
- Implicit fetchers: HTML→PDF (WeasyPrint, pdfkit/wkhtmltopdf), image loaders, XML entities, `pandas.read_csv(url)`.
- `requests` has no default timeout → always pass `timeout=`.
- Grep: `requests\.(get|post|put|request)|httpx\.|aiohttp|urlopen\(|urllib3|pycurl|read_(csv|json|html)\(\s*(url|request)|allow_redirects|follow_redirects`

## Cryptography & randomness
- `random.random|randint|choice|choices|getrandbits|shuffle`, `random.seed`, `uuid.uuid1` for tokens/OTPs/IVs → `secrets.token_urlsafe(32)`, `secrets.token_bytes`, `secrets.choice`, `os.urandom`. `uuid.uuid4()` is fine for IDs.
- `hashlib.md5|sha1` for security uses → `hashlib.sha256`/`blake2b`; mark non-security uses with `usedforsecurity=False`. MAC: `hmac.new(key, msg, 'sha256')`; compare with `hmac.compare_digest`, never `==`.
- `cryptography`:
  - `Cipher(algorithms.AES(k), modes.ECB())`, `modes.CBC(static_iv)`, CBC without HMAC → `AESGCM(key).encrypt(os.urandom(12), data, aad)`, `ChaCha20Poly1305`, or `Fernet`.
  - `TripleDES`, `ARC4`, `Blowfish` (moved to `decrepit`) → AES.
  - RSA `padding.PKCS1v15()` for encryption → `padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)`; signatures PSS or Ed25519.
  - `rsa.generate_private_key(key_size < 2048)` → ≥ 3072.
- PyCrypto (`Crypto.*`, dead) → PyCryptodome (`AES.new(k, AES.MODE_GCM)`) or `cryptography`.
- Hard-coded keys/IVs → secret store.
- Password-derived keys → `hashlib.scrypt` or `hashlib.pbkdf2_hmac('sha256', pw, salt, 600_000)`.
- TLS verification disabled → `ssl.create_default_context()` (TLS 1.2+ since 3.10), `verify=True` or a CA bundle path. Flag:
  - `requests.*(verify=False)`, `session.verify = False`, `urllib3.disable_warnings()`.
  - `ssl._create_unverified_context()`, `CERT_NONE`, `check_hostname = False`, `PROTOCOL_TLSv1`.
  - httpx `verify=False`, aiohttp `ssl=False`.
  - Env: `PYTHONHTTPSVERIFY=0`, empty `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`.
- Grep: `\brandom\.(random|randint|choice|choices|getrandbits|seed)|uuid1|hashlib\.(md5|sha1)|modes\.ECB|PKCS1v15|TripleDES|ARC4|from Crypto\.|verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context|disable_warnings|ssl\s*=\s*False`

## Password hashing
- `hashlib.sha256(pw)`/md5, unsalted or single-round hashes, `==` comparison, the removed `crypt` module → `argon2-cffi` `PasswordHasher().hash/verify` (+ `check_needs_rehash`), `bcrypt.hashpw(pw, bcrypt.gensalt(rounds=12))` + `bcrypt.checkpw`, or `pwdlib`.
- passlib is unmaintained and breaks with newer bcrypt → migrate.
- bcrypt handles at most 72 bytes; recent versions raise on longer input → cap length or use Argon2.
- Django:
  - `PASSWORD_HASHERS` default is PBKDF2-SHA256 → prefer `Argon2PasswordHasher` first (needs argon2-cffi).
  - Remove `MD5PasswordHasher`, `UnsaltedSHA1PasswordHasher`, `UnsaltedMD5PasswordHasher` (tests only).
  - Configure `AUTH_PASSWORD_VALIDATORS`; use `make_password`/`check_password`.
- Werkzeug `generate_password_hash` (scrypt default since 3.0) / `check_password_hash` are fine. Flask-Bcrypt is fine.
- Grep: `hashlib\.\w+\(\s*(password|pw|pwd)|PASSWORD_HASHERS|MD5PasswordHasher|Unsalted|passlib|bcrypt|argon2|generate_password_hash|check_password`

## Sessions, cookies & tokens (JWT)
- Django settings:
  - `SESSION_COOKIE_SECURE = True` and `CSRF_COOKIE_SECURE = True` (default False).
  - `SESSION_COOKIE_HTTPONLY` (default True), `SESSION_COOKIE_SAMESITE = 'Lax'` (default).
  - `SESSION_COOKIE_AGE` (default 2 weeks → shorter), `SESSION_EXPIRE_AT_BROWSER_CLOSE`.
  - The `signed_cookies` session engine is client-side and not revocable.
  - `django.contrib.auth.login()` rotates the key (`cycle_key`). Custom login (`request.session['uid'] = ...`) → call `request.session.cycle_key()`. `logout()` flushes.
- Flask:
  - `SECRET_KEY` hard-coded or weak (`'dev'`, `'changeme'`) → env value of ≥ 32 random bytes; rotate via `SECRET_KEY_FALLBACKS` (3.1).
  - Session cookie flags: `SESSION_COOKIE_SECURE = True` (default False), `SESSION_COOKIE_SAMESITE = 'Lax'` (default None), `PERMANENT_SESSION_LIFETIME` (default 31 days → shorter).
  - The session is client-readable → no secrets inside, and no regeneration on login → `session.clear()` before setting the identity.
  - Flask-Login `session_protection = "strong"`, `REMEMBER_COOKIE_SECURE/HTTPONLY/SAMESITE`; Flask-Session for server-side sessions.
- Starlette/FastAPI: `SessionMiddleware(secret_key=..., https_only=True, same_site='lax', max_age=...)` (`https_only` defaults to False); `response.set_cookie(..., httponly=True, secure=True, samesite='lax')`.
- PyJWT:
  - `jwt.decode(t, options={"verify_signature": False})`, `get_unverified_header/claims` used for authz → `jwt.decode(t, key, algorithms=["RS256"], audience=..., issuer=..., options={"require": ["exp", "iat"]})`. Never mix HS/RS keys.
  - `python-jose` (2024 alg-confusion CVEs, poorly maintained) → PyJWT, `joserfc` or Authlib.
- FastAPI `OAuth2PasswordBearer` only extracts the token; the dependency must verify it. `auto_error=False` returns `None` → handle it.
- DRF SimpleJWT: `SIGNING_KEY` defaults to `SECRET_KEY`; keep `ACCESS_TOKEN_LIFETIME` short; `ROTATE_REFRESH_TOKENS` + `BLACKLIST_AFTER_ROTATION`.
- Grep: `SESSION_COOKIE_(SECURE|HTTPONLY|SAMESITE|AGE)|CSRF_COOKIE_SECURE|SECRET_KEY\s*=|session\[|cycle_key|SessionMiddleware|set_cookie\(|jwt\.decode|verify_signature|get_unverified|from jose|OAuth2PasswordBearer`

## Authentication & access control mechanisms
- Django views:
  - Views lacking `@login_required`/`LoginRequiredMixin`/`@permission_required`/`PermissionRequiredMixin`/`user_passes_test` → add them.
  - Deny by default: `LoginRequiredMiddleware` (5.1+) with `@login_not_required` opt-outs.
  - Cross-check every `urls.py` route. Restrict `/admin/` (IP/2FA); `is_staff` ≠ `is_superuser`.
- DRF:
  - `DEFAULT_PERMISSION_CLASSES` defaults to `AllowAny` → `IsAuthenticated` globally; review every `permission_classes = [AllowAny]`.
  - `has_object_permission` runs only via `get_object()`, not on list views or custom queries → scope `get_queryset()` by `request.user`.
  - Viewsets expose PUT/PATCH/DELETE → `http_method_names` or mixins. `@action(permission_classes=...)` overrides.
  - Throttling: `DEFAULT_THROTTLE_CLASSES`.
- Flask:
  - `@login_required` must sit below `@app.route` (route outermost), otherwise it is not applied.
  - Blueprint-wide `before_request` guards; Flask-Login `current_user.is_authenticated`; Flask-Principal/Flask-Security roles.
- FastAPI:
  - Auth via `Depends(get_current_user)` per route, or `APIRouter(dependencies=[Depends(...)])`/app-level dependencies (deny by default); `Security(..., scopes=[...])`.
  - Routes added without the dependency are public.
- Object level (IDOR/BOLA): `get_object_or_404(Order, pk=pk)` → `get_object_or_404(Order, pk=pk, owner=request.user)`; SQLAlchemy queries filter by `owner_id == current_user.id`. Libraries: django-guardian, django-rules.
- Template/UI checks (`{% if user.is_staff %}`) are not authorization.
- Brute force: django-axes, DRF throttles, Flask-Limiter, slowapi (FastAPI) per account + IP. `REMOTE_ADDR` behind a proxy needs a trusted-proxy configuration.
- Grep: `login_required|LoginRequiredMixin|permission_required|LoginRequiredMiddleware|login_not_required|DEFAULT_PERMISSION_CLASSES|AllowAny|permission_classes|has_object_permission|get_queryset|get_object_or_404|Depends\(|dependencies=|@app\.route`

## CSRF / CORS / security headers
- Django CSRF:
  - Keep `CsrfViewMiddleware` in `MIDDLEWARE`; remove `@csrf_exempt`; put `{% csrf_token %}` in every POST form.
  - `CSRF_TRUSTED_ORIGINS` must hold exact origins with scheme (no broad wildcards).
  - DRF `SessionAuthentication` enforces CSRF; token/JWT auth needs none.
- Django headers:
  - `SECURE_SSL_REDIRECT`, `SECURE_HSTS_SECONDS` (+ `INCLUDE_SUBDOMAINS`/`PRELOAD`), `SECURE_CONTENT_TYPE_NOSNIFF`.
  - `X_FRAME_OPTIONS = 'DENY'` (default) with `XFrameOptionsMiddleware`, `SECURE_REFERRER_POLICY`, `SECURE_CROSS_ORIGIN_OPENER_POLICY`.
  - CSP: Django 6.0 `ContentSecurityPolicyMiddleware` + `SECURE_CSP`, or `django-csp`.
  - `SECURE_PROXY_SSL_HEADER` only behind a proxy that strips the header.
- Flask: no CSRF by default → Flask-WTF `CSRFProtect(app)`. Flag `WTF_CSRF_ENABLED = False` and `@csrf.exempt`. Headers via flask-talisman (maintained fork) or `after_request`.
- FastAPI: no CSRF → cookie-authenticated state changes need a token/double-submit/Origin check; bearer header auth avoids the issue.
- State-changing GET views (`@require_GET` delete, `methods=["GET", "POST"]` on mutations) → POST-only (`@require_POST`).
- CORS → exact origin lists. Flag:
  - django-cors-headers `CORS_ALLOW_ALL_ORIGINS = True` (+ `CORS_ALLOW_CREDENTIALS`), loose `CORS_ALLOWED_ORIGIN_REGEXES` → `CORS_ALLOWED_ORIGINS = [...]`.
  - flask-cors `CORS(app)` (default `*`), `supports_credentials=True` with wide origins.
  - Starlette `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` (echoes the Origin for credentialed requests), unanchored `allow_origin_regex`.
- Grep: `csrf_exempt|CsrfViewMiddleware|CSRF_TRUSTED_ORIGINS|WTF_CSRF_ENABLED|CSRFProtect|SECURE_(SSL_REDIRECT|HSTS|PROXY_SSL_HEADER|CSP)|X_FRAME_OPTIONS|CORS_ALLOW_ALL|CORS_ALLOWED_ORIGIN_REGEXES|CORS\(|allow_origins|allow_credentials|allow_origin_regex`

## Error handling & logging
- Debug modes left on in prod:
  - Django `DEBUG = True` (exposes settings, SQL, tracebacks) and `ALLOWED_HOSTS = ['*']` → `DEBUG = False`, explicit hosts, custom `handler404`/`handler500`.
  - Flask `app.run(debug=True)` / `FLASK_DEBUG=1` exposes the Werkzeug debugger console (RCE; the PIN is derivable) → never in prod. `app.run(host='0.0.0.0')` → gunicorn/uvicorn behind a proxy.
  - FastAPI `FastAPI(debug=True)` returns tracebacks.
  - Public `/docs`, `/redoc`, `/openapi.json` on private APIs → `docs_url=None`, `openapi_url=None`.
- Leaking error responses: `return str(e)`, `traceback.format_exc()` in responses, `HTTPException(detail=str(e))` → generic message + correlation ID.
- Pydantic 422 errors echo `input` values (may reflect secrets) → custom handler if sensitive.
- Django `ADMINS` error mails include request data → `@sensitive_variables`, `@sensitive_post_parameters`.
- Fail-open: bare `except: pass` or `except Exception: return True` around auth/signature checks → deny on error.
- Logging:
  - f-strings with user data in log calls (log injection) → `logger.info("user %s", user)` + CR/LF stripping or JSON logs.
  - Never log passwords, tokens, `Authorization` headers or full request bodies.
  - `logging.config.listen()` executes received config → don't expose it. `DEBUG` log level in prod.
- Grep: `DEBUG\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*['"]\*|debug\s*=\s*True|FLASK_DEBUG|host\s*=\s*['"]0\.0\.0\.0|traceback\.format_exc|return\s+str\(e|detail\s*=\s*str\(|except\s*:\s*pass|except Exception[^:]*:\s*return True|logging\.config\.listen`

## Secrets & configuration
- Hard-coded secrets → env vars or a secret manager. Rotate Django keys via `SECRET_KEY_FALLBACKS`. Typical leaks:
  - Django `SECRET_KEY` literals (`django-insecure-` prefix from `startproject`), `DATABASES` passwords.
  - Flask `SECRET_KEY`, API keys in `settings.py`/`config.py`.
  - Committed `.env` (python-dotenv); notebook outputs (`.ipynb`) containing tokens.
- `os.environ.get("SECRET_KEY", "default")` fallbacks → `os.environ["SECRET_KEY"]` (fail fast). pydantic-settings → `SecretStr` fields.
- Django prod hygiene: `python manage.py check --deploy`; no `django-debug-toolbar` in prod `INSTALLED_APPS`; DB TLS (`sslmode=require|verify-full`).
- Grep: `SECRET_KEY\s*=\s*['"]|django-insecure|(password|passwd|api_key|token|secret)\s*=\s*['"][^'"]{6,}|environ\.get\([^)]*,\s*['"]|load_dotenv|debug_toolbar`

## Concurrency
- The GIL is not thread safety. Module-level mutable globals shared by threaded workers (gunicorn `--threads`, `ThreadPoolExecutor`) → locks or request-local state (`contextvars`, Flask `g`). Free-threaded CPython (3.13t/3.14t) exposes races more often.
- DB check-then-act (balance/stock/coupon checks, `get_or_create` without a unique constraint) → `transaction.atomic()` + `select_for_update()`, `F()` expressions (`update(balance=F('balance') - x)` with a condition), unique constraints; SQLAlchemy `with_for_update()`.
- asyncio: an `await` between check and use is a race → atomic DB operations. Blocking calls (`requests`, bcrypt, heavy CPU) inside `async def` stall the event loop → `def` endpoints, `run_in_threadpool`, async clients.
- File TOCTOU (`os.path.exists` then `open`) → `open(p, 'x')` / `os.open(p, O_CREAT | O_EXCL)`. `tempfile.mktemp` → `mkstemp`. Celery tasks must be idempotent (retries).

## Memory safety / native interop
- CPython is memory-safe for pure Python code. Native risk: C extensions, `ctypes` (`cast`, `string_at`, `memmove`, `from_address`), `cffi`, Cython (`boundscheck(False)`), `mmap`, native parsers (Pillow, lxml, numpy) → keep patched; treat untrusted images/archives as dangerous.
- DoS limits:
  - `int(huge_str)` is capped by `sys.set_int_max_str_digits` (4300) → don't raise it.
  - Deeply nested `json.loads` → `RecursionError`.
  - `zlib.decompress` without `max_length`, `gzip` without caps.
  - Regex backtracking; `math.factorial`/`**` on user sizes.
- Grep: `ctypes|cffi|from_address|string_at|memmove|boundscheck|set_int_max_str_digits|zlib\.decompress|decompressobj`

## Dependency & build security
- Pin and hash: `pip install --require-hashes -r requirements.txt` (`pip-compile --generate-hashes`), or committed `poetry.lock`/`uv.lock`/`Pipfile.lock`. Flag unpinned `>=` in apps and `git+https://...` without a commit hash.
- Index confusion: `--extra-index-url` (dependency confusion) → a single `--index-url` or per-package index pinning (uv `index` + `explicit = true`). Flag `trusted-host`/`http://` indexes in `pip.conf`/`PIP_INDEX_URL`.
- `setup.py` runs code at install; sdists build arbitrary code → prefer wheels, review build backends.
- Unmaintained packages: PyCrypto, python-jose, passlib, `bleach` (deprecated), old `defusedxml.lxml`.
- Versions to flag:
  - PyYAML < 5.4 (FullLoader RCE), Jinja2 < 3.1.6, Werkzeug < 3.0.6.
  - requests < 2.32.4 (`.netrc` credential leak / `verify=False` session reuse), urllib3 1.x.
  - Django outside 5.2 LTS / 6.x, Pillow and lxml with known CVEs, cryptography < 42 (OpenSSL fixes).
- CI: `pip-audit` / `osv-scanner` on lockfiles; Dockerfiles copying `.env` or running as root; `pip install` from URLs in build scripts.
