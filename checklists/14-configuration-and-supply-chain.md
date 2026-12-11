---
id: CFG
title: Configuration, Deployment Hardening and Supply Chain
version: 1.0
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: always
course_refs: L01/s9-22 (supply chain; WAF/IPS only as defense in depth; Code Red/WannaCry patch lag); L02/s13 (compiler and OS protections, never ignore warnings); L03 K2, K6 Deprecated code (s.17), K* Environment (s.19, insecure compiler optimization); L04 App s.13-16 (Security Misconfiguration), App s.18-25 (Attack Protection, Known Vulnerable Components), P1 s.44/s.51-52, P3 s.39-45; L06 S06-8/9, S06-15..21 (Defense in Depth, Least Privilege, Separation of Privileges, Secure by Default, Minimize Attack Surface); L07 JSSE defaults; L08 (least-privilege DB user, HTTPS, dev-mode settings); L09 (HTTPS-only API, dev settings); L10 R4/R9/R10/R13; L11 slide 14 notes (WAF impedes, does not fix); Lab 2.1; Lab 5.6; Lab 8 Ch2/Ch4/Ch5; Lab 9; Exam Q2d
standards: OWASP A05:2021; OWASP A06:2021; OWASP A08:2021; OWASP ASVS V14; CWE-16; CWE-250; CWE-489; CWE-1104; CWE-1188; CWE-829
---

# Configuration, Deployment Hardening and Supply Chain

## Mindset
The course calls security misconfiguration "mainly configuration issues, not programming mistakes"
(L04 App s.13): unnecessary features, default accounts with default passwords, insecure framework
settings. Frameworks have good security features but are "not necessarily secure by default" —
"understand your frameworks / libraries and configure them correctly" (App s.16); in practice most
findings are **explicit opt-outs** of secure defaults (L08). The Environment kingdom (K*) is "all of
the stuff that is outside of your own code but still critical to the security of the software you
create" (L03/s19): compilers, runtimes, frameworks, libraries, build and deployment. Least privilege
(S06-15/16) decides how bad a successful attack gets — Lab 2.1: a server run as root plus a path
traversal let the tester overwrite `/etc/shadow`. A WAF, IPS or proxy is never the fix: reactive
devices "cannot detect all attack variations" (L01/s20) and only "may impede" (L11 slide 14 notes).
Much configuration lives outside the repository (app server, reverse proxy, CI settings, cluster
manifests): per the course rule "Don't make security assumptions" (L10 slide 63 notes) a control you
cannot see is treated as absent — but record it as an assumption instead of asserting a production
vulnerability. This module owns the **configuration, deployment and supply-chain view**; where a
sibling module owns the code or authorization view of the same topic, the Boundaries section says
who files the finding.

## Hunting method
1. **Inventory configuration and build files**: `application*.properties|yml`, `bootstrap.yml`,
   `settings*.py`, `.env*`, `config/environments/*.rb`, `appsettings*.json`, `web.config`,
   `launchSettings.json`, `php.ini`, `.htaccess`, `next.config.*`, `nuxt.config.*`, `server.xml`,
   `tomcat-users.xml`, `web.xml`, nginx/Apache/HAProxy configs, `Dockerfile*`, `docker-compose*.yml`,
   `k8s/`, `helm/`, `*.tf`, CloudFormation/Bicep, `.github/workflows/*.yml`, `.gitlab-ci.yml`,
   `Jenkinsfile`, `azure-pipelines.yml`, `.circleci/config.yml`, `Procfile`, systemd units, start
   scripts, `Makefile`/`CMakeLists.txt`, all dependency manifests and lockfiles, Electron `main.*`.
2. **Determine the production profile**: which config is active in the shipped artifact
   (`spring.profiles.active`, `SPRING_PROFILES_ACTIVE` in Dockerfile/compose/k8s, `NODE_ENV`,
   `DJANGO_SETTINGS_MODULE`, `ASPNETCORE_ENVIRONMENT`, `RAILS_ENV`, `APP_ENV`, build variants), which
   files are packaged (Dockerfile `COPY`, `.dockerignore`, jar resources, build output dirs) and what
   the default is when no profile/env var is set — a fail-open default is a finding (Secure by
   Default, S06-20).
3. **Grep for opt-outs and dangerous toggles** listed in the checks (debug, `disable()`, `permitAll`,
   `exempt`, `*`, `0.0.0.0`, `privileged`, `root`, `latest`, `http://`, `=0`, `false`).
4. **Dependencies**: read manifests *and* lockfiles (resolved versions). Auditors must not use the
   network, install tools or run builds (`prompts/auditor.md`): do **not** run `npm install`,
   `mvn`, `gradlew`, `pip install` or any `audit` command that contacts an advisory service. A
   scanner may be used only if it is already installed, works fully offline against a local
   database and only reads the project (e.g. `osv-scanner scan --offline`, `trivy fs --offline-scan`,
   `cargo audit --no-fetch`, `bundle audit check` without `update`, `govulncheck -db file://...`);
   read its stdout, write nothing. Otherwise match versions manually against known ranges and put
   the online commands (`npm audit`, `pip-audit`, Dependency-Check, `govulncheck`, `cargo audit`,
   `bundle audit`, `composer audit`) into `remediation.verification_commands` for the developers.
5. **Pipelines and deployment**: read CI workflows for triggers, token permissions, secret use and
   prod-deploy gates; read container and IaC files for user, capabilities, published ports.
6. **Decide per check** with evidence (file:line). Settings that live outside the repo → explicit
   assumption in `scope_notes`/`open_questions` and `not_verified`, unless the repo default is itself
   insecure. When a setting is owned by another module, record it in the coverage note with the
   owner's check id (e.g. "see ERR-03") or as `open_questions` entry `"[for ERR] ..."` instead of
   filing a duplicate finding.

## Checks

### CFG-01 — Production profile: debug mode, dev servers and diagnostic switches off

- **Classification:** K* Environment (debug mode, framework misconfiguration) · STRIDE I, E · CWE-489, CWE-215, CWE-532 · OWASP A05:2021 · typically a *bug* (config error); *flaw* if there is no dev/prod separation at all
- **Tier:** P1 — debug or dev mode in production, fast, high impact
- **Course:** L08: during development the course renames `error.html` to `_error.html` and adds four `spring.web.error.*` lines — "Don't forget to remove the four lines and to rename the error templates to the original file names in production!" (the course's own v03–v06 code ships in dev state). L09 slide 11: dev settings "make sense during development, but should be removed in production". L04 App s.13-16: insecure framework settings, overly informative errors. FunnyMoney R10/T10: sensitive data must not be logged — logging full requests for diagnostics "makes no sense, because developers would see sensitive data" (L10 exercise).
- **Applies when:** always (every framework/runtime has debug or development switches).
- **Look for:**
  - Framework debug/dev mode on in production configs, or as the default when no env var is set (`os.getenv("DEBUG", "True")`).
  - Development servers as production entry point in `Dockerfile CMD`, `Procfile`, systemd units: `flask run`, `manage.py runserver`, `next dev`, `nuxt dev`, `nodemon`, `ng serve`, `webpack-dev-server`, `php -S`, `rails s -e development`, `dotnet watch`.
  - Developer tooling packaged into production: `spring-boot-devtools` not `optional`/`developmentOnly`, Django Debug Toolbar / `django-extensions` in `INSTALLED_APPS` without a `DEBUG` guard, Rails `web-console`/`better_errors` outside the `:development` group, Laravel Telescope/Ignition with `APP_DEBUG=true`, Werkzeug debugger (`use_debugger=True`).
  - Diagnostic switches: root/framework/security loggers at DEBUG/TRACE, SQL **bind-value** logging, request/response body logging, TLS debug flags.
  - Error-detail properties and error pages are owned by ERR-02/ERR-03 — note them with a pointer if you see them.
- **Language hints:**
  - Spring/Java: `debug=true`, `logging.level.root=DEBUG`, `logging.level.org.springframework.security=DEBUG|TRACE`, `spring.jpa.show-sql=true`, `logging.level.org.hibernate.orm.jdbc.bind=TRACE` (older `org.hibernate.type.descriptor.sql`), `CommonsRequestLoggingFilter.setIncludePayload(true)`, `-Djavax.net.debug=ssl|all`.
  - Python: Django `DEBUG = True` (also stores every SQL query in memory and serves static files), `LOGGING` with `django.db.backends` at DEBUG; Flask `app.run(debug=True)`, `FLASK_DEBUG=1`.
  - Node: `NODE_ENV` unset or `development` (Express then enables verbose behaviour and view-cache off), `DEBUG=*`, `morgan('dev')` with body tokens, `pino` level `trace`.
  - ASP.NET: `ASPNETCORE_ENVIRONMENT=Development` in Dockerfile/compose, `optionsBuilder.EnableSensitiveDataLogging()`, `UseHttpLogging()` with `RequestBody`; classic `<compilation debug="true">`, `<trace enabled="true">`.
  - PHP: Laravel `APP_DEBUG=true`, Symfony `APP_ENV=dev`, Xdebug enabled in the production image.
  - Rails: `config.log_level = :debug` in production, `filter_parameters` without `:password`, `:token`.
  - Go: `gin.SetMode(gin.DebugMode)` / missing `GIN_MODE=release`.
- **Pass criteria:** the shipped artifact runs a production profile with debug/dev mode off, a production-grade server, no developer tooling, log levels INFO or higher and no payload/bind-value logging.
- **Verify before reporting:** identify the active production profile (hunting step 2). `DEBUG=True` only in `settings/dev.py` that is not used in production → `pass` (note it). If the production value comes from an env var outside the repo, the repo default decides: fail-open default → finding; safe default → `pass`; unknown → `not_verified` + assumption.
- **Secure pattern:** profile-specific config (`application-dev.yml`, `settings/dev.py`, `if (env.IsDevelopment())`), safe defaults (`DEBUG = os.environ.get("DJANGO_DEBUG") == "1"`), `ENV NODE_ENV=production` in the image, production servers (gunicorn/uvicorn, `node server.js`, Kestrel, Puma), devtools as `developmentOnly`.
- **Insufficient fixes / anti-patterns:** deleting dev settings entirely (developers re-add them to the shared config); relying on "nobody knows the debug URL"; a proxy hiding error pages while the app runs in debug mode.
- **Rating hints:** Low–Medium for information aids (the course rates version disclosure Low, S06-6); High/Critical when an interactive debugger/console is reachable (code execution) or credentials/card data are logged.
- **Fix constraints (for remediation tasks):** keep the developer experience — move settings into a dev profile, don't delete them. Smoke check: start with the production profile (in CI or by the developer), request a missing route and perform a login → no debug page, no credentials or bind values in the log; dev profile unchanged.

### CFG-02 — Environment separation: test-only security bypasses and dev settings reachable in production

- **Classification:** K* Environment / K6 Code Quality (leftover debug code) · STRIDE E, S · CWE-489, CWE-1188, CWE-912 · OWASP A05:2021 · *flaw* when the bypass is part of the design, otherwise *bug*
- **Tier:** P1 — test bypasses reachable in prod = auth bypass
- **Course:** L08/L09 dev-vs-production practice (the course's own code was left in dev state); S06-20 Secure by Default; S06-12 Fail Securely ("a failure must not compromise the security", e.g. a missing configuration); L03/s16 "forgetting to remove old code"; S06-21 Minimize Attack Surface. Test-bypass patterns are `[added]`.
- **Applies when:** always.
- **Look for:**
  - Default profile is development: `spring.profiles.active=dev` (or `spring.profiles.default`) in the packaged `application.properties`; `manage.py`/`wsgi.py` defaulting `DJANGO_SETTINGS_MODULE` to `settings.dev`; `RAILS_ENV`/`NODE_ENV`/`APP_ENV` missing in the image; `launchSettings.json` used for deployment.
  - Dev/test configuration bundled into the artifact and activatable: `.env.development`/`.env.local` copied into the image, `application-test.yml` with security disabled in `src/main/resources`, test fixtures/seeders run on production startup.
  - Security switches that can turn protection off: `AUTH_ENABLED=false`, `SKIP_AUTH`, `DISABLE_SECURITY`, `security.enabled=false`, `feature.mfa=false` defaults, `@ConditionalOnProperty(name="security.disabled")`, `@Profile("!prod")` beans that `permitAll()` (check the guard semantics — `!prod` is active whenever "prod" is not explicitly set).
  - Mock/fake authentication compiled into production code: `MockAuthFilter`, `FakeLoginController`, `if (env == 'test') req.user = {...}`, `X-Test-User` headers honored outside tests.
  - Test/e2e helper endpoints: `/test/login-as`, `/__e2e__/reset`, `/seed`, `/api/dev/*` registered without an environment guard.
  - Magic values for testers (OTP `000000`, master password) → credentials themselves are AUTHN-05; here: the environment mechanism that should exclude them.
- **Language hints:** Spring `@Profile`, `@ConditionalOnProperty` · Django `if settings.DEBUG:` around URL patterns · Express `if (process.env.NODE_ENV !== 'production') app.use(...)` (inverted defaults!) · ASP.NET `if (!env.IsProduction())` · Rails `if Rails.env.development?` routes · Go build tags (`//go:build dev`) · Laravel `App::environment('local')`.
- **Pass criteria:** production is selected explicitly and safely by default; no test-only bypass is compiled into the production artifact or activatable by configuration/request; security toggles default to secure.
- **Verify before reporting:** whether the bypass is reachable in production (code in `src/test`, `devDependencies`, excluded build tags → `pass`); whether activation needs an env var an attacker cannot set (design risk, Low–Medium) or a request value (Critical).
- **Secure pattern:** test helpers only in test source sets/modules; positive guards (`@Profile("dev")`, not `!prod`) plus an explicit production profile; startup check that refuses to boot with dev/test settings in production; security toggles absent or default-on.
- **Insufficient fixes / anti-patterns:** "only QA knows the header/OTP"; obscure endpoint names; guards based on `Host` headers.
- **Rating hints:** request-activatable bypass in production → Critical; dev profile as silent default → Medium; bypass that needs an internal config change → Low.
- **Fix constraints (for remediation tasks):** keep the test suites and e2e environments working by moving helpers to test scope/profiles; regression: production profile → helper endpoints 404, bypass header ignored, startup fails with a dev profile in production mode.

### CFG-03 — Default accounts and sample applications in deployed components

- **Classification:** K* Environment (default credentials, sample apps) · STRIDE S, E, I · CWE-1392, CWE-1188, CWE-489 · OWASP A05:2021, A07:2021 · typically a *bug*
- **Tier:** P1 — default credentials and sample apps are routinely exploited
- **Course:** L04 App s.13-14: "enabled default accounts with default passwords"; Tomcat default webapps `docs`, `examples`, `host-manager`, `manager`, `ROOT` → remove in production; `tomcat-users.xml` `<user username="admin" password="password" roles="admin-gui,manager-gui"/>`. Lab 8 Ch5: traversal dropped `shell.jsp` into `webapps/examples/` because `/examples` executes JSP — fix includes "disable/remove the Tomcat examples app". S06-20: "No default passwords ... Force the user to set or change the password during initial configuration". S06-21: install only necessary software. L08: DB password `marketplace` "is a poor choice, but is fine for demonstration purposes". Exam Q6b: launch code `00000000`.
- **Applies when:** the repo deploys third-party components (app servers, databases, brokers, caches, admin UIs) or builds images based on them.
- **Look for:**
  - App-server images keeping default content: `FROM tomcat` without `rm -rf $CATALINA_HOME/webapps/*`, copying `webapps.dist` back, JBoss/WildFly default `welcome-content`, IIS default site.
  - Diagnostic/sample pages shipped in images: `phpinfo()` files, `adminer.php`, phpMyAdmin, Apache `server-status`/`server-info`, framework scaffold/demo routes (`HelloController`, `/demo`, `/sample`).
  - Component defaults in compose/Helm/IaC/config: `tomcat-users.xml` with literal users, `MYSQL_ROOT_PASSWORD: root|password`, `POSTGRES_PASSWORD: postgres`, `RABBITMQ_DEFAULT_USER/PASS: guest`, Redis without `requirepass`/`protected-mode no`, MongoDB without `--auth`, Elasticsearch `xpack.security.enabled=false`, Grafana `GF_SECURITY_ADMIN_PASSWORD=admin`, MinIO `minioadmin`, Keycloak `KEYCLOAK_ADMIN_PASSWORD=admin`, Jenkins setup wizard disabled.
  - Seed scripts creating platform admin users with known passwords (`docker-entrypoint-initdb.d/*.sql`, Helm `initdb`).
- **Language hints:** Dockerfile `FROM`/`RUN rm` · compose `environment:` · Helm `values.yaml` · Tomcat `conf/tomcat-users.xml`, `webapps/` · Apache `mod_status` · nginx `stub_status`.
- **Pass criteria:** deployables contain only the needed applications; no third-party component runs with default or well-known credentials; bootstrap requires setting real passwords (from a secret store).
- **Verify before reporting:** compose files used only for local development (check README/CI deploy target) → Info note; whether the component is reachable (published port, public route). The application's **own** login credentials and backdoors → AUTHN-05; authorization on the app's management UI → AUTHZ-14; leftover backup/dump files → DATA-12; secret values themselves → DATA-04.
- **Secure pattern:** clean images (`RUN rm -rf /usr/local/tomcat/webapps/*`), passwords via secrets (`MYSQL_ROOT_PASSWORD_FILE`, `${VAR:?must be set}`), components bound to internal networks.
- **Insufficient fixes / anti-patterns:** documenting "please change the default password"; renaming `/manager` to an obscure path (S06-27).
- **Rating hints:** Internet-reachable manager/admin console with default credentials → Critical (WAR deployment → code execution); sample app as execution context → High; internal-only default password → Medium; dev-only compose → Info.
- **Fix constraints (for remediation tasks):** keep local development convenient (`.env.example`, dev compose with `127.0.0.1` bindings); smoke check: build the image, list `webapps/`, request `/examples/`, `/manager/html`, `/phpinfo.php` → 404.

### CFG-04 — Management, monitoring and debug endpoints enabled or exposed

- **Classification:** K* Environment · STRIDE I, E, D · CWE-749, CWE-215, CWE-306 · OWASP A05:2021 · *flaw* if management shares the public listener by design, otherwise *bug*
- **Tier:** P1 — exposed actuator/debug endpoints leak secrets fast
- **Course:** S06-21 Minimize Attack Surface, review question "Are management interfaces (metrics, health, JMX, actuator `[added]`) exposed publicly?"; L02/s14 and L10 slide 62: admin functionality in a separate application reachable "only from the company-internal admin network or over VPN"; L10 library R4 "Only TCP ports 22 / 443 are reachable from the outside".
- **Applies when:** the application exposes HTTP/RPC listeners or runs in a runtime with remote diagnostics (JVM, Node, Go, .NET, Python).
- **Look for (what is enabled and where it listens):**
  - Spring Boot: `management.endpoints.web.exposure.include=*` (or `env`, `heapdump`, `threaddump`, `logfile`, `shutdown`, `jolokia`, `gateway`, `configprops`), `management.endpoint.shutdown.enabled=true`, `management.endpoint.env.show-values=ALWAYS`, management on the app port (no `management.server.port`/`address`), `spring.h2.console.enabled=true` (+ `settings.web-allow-others=true`).
  - Remote debugging/inspection: `-agentlib:jdwp=...address=*:5005`, `-Dcom.sun.management.jmxremote.authenticate=false`/`ssl=false`, `node --inspect=0.0.0.0`, `import _ "net/http/pprof"` on the public `DefaultServeMux`, `expvar`, `debugpy.listen(("0.0.0.0", ...))`.
  - Admin/ops UIs bundled in the app: Django admin at `/admin/`, Flask-Admin, `mount Sidekiq::Web`, Hangfire dashboard, Elmah, Spring Boot Admin, Prometheus `/metrics` with business data.
  - `[added]` API explorers/introspection in production: `UseSwaggerUI()` unconditionally, springdoc `springdoc.swagger-ui.enabled=true` in prod, GraphQL `introspection: true`, GraphiQL/Playground.
- **Language hints:** see above; also Dockerfile `EXPOSE 5005|9229|9010`, compose `ports:` for debug/JMX ports, k8s `containerPort` for management.
- **Pass criteria:** management/debug endpoints are disabled, or bound to a separate internal port/interface and protected; only minimal health information is public.
- **Verify before reporting:** check whether the management port is published (Dockerfile, compose, k8s Service/Ingress). Ownership: missing **authorization** on an endpoint that must exist → AUTHZ-14; **which secrets** a diagnostic endpoint discloses → DATA-15; internal endpoints trusting network position → FILE-10. CFG-04 files the finding when the problem is that the endpoint is enabled/exposed at all.
- **Secure pattern:** `management.endpoints.web.exposure.include=health,info`, `management.server.port=8081`, `management.server.address=127.0.0.1`; pprof/debug listeners on localhost only; API docs only in non-production profiles.
- **Insufficient fixes / anti-patterns:** moving the endpoint to an unusual base path (obscurity, S06-27).
- **Rating hints:** public `env`/`heapdump` → High; `shutdown` → Medium (DoS); JDWP/inspector/`jolokia`/`gateway` reachable → Critical (code execution); `health` only → pass.
- **Fix constraints (for remediation tasks):** keep orchestrator liveness/readiness probes working (move probes to the management port if needed); keep developer access in the dev profile; regression: `GET /actuator/env` (or equivalent) → 401/403/404, health → 200.

### CFG-05 — Least-privilege database account

- **Classification:** K3 Security Features (least privilege violation) · STRIDE E, T, I · CWE-250, CWE-272 · OWASP A05:2021 · *flaw* if one all-powerful account is the design, *bug* if grants are misconfigured
- **Tier:** P2 — damage limiter; needs DB grant analysis
- **Course:** S06-16 bad example: a web-app DB user with full rights, "sometimes including schema modification ... an SQL injection then exposes all tables". L08 "Data Model (2)": dedicated user `marketplace` with `GRANT SELECT ON marketplace.*` and `GRANT INSERT, DELETE` on `Product`/`Purchase` — "only the necessary rights needed by the application (principle of least privilege)"; it limits damage ("cannot execute DROP, ALTER") but not reads within the granted scope. L04 P1 s.44 "Access the database with minimal privileges". L10 library R13. Lab 9: the restricted grants stopped an over-posting UPDATE (defense in depth). L01: Heartland — SQLi escalated to OS command execution.
- **Applies when:** the application uses a database or data service with its own accounts.
- **Look for:**
  - Runtime connection users `root`, `sa`, `postgres`, `admin`, `dbo`, `sys`, `rdsadmin`; Mongo `root`/`dbOwner`/`userAdminAnyDatabase` roles.
  - Grant scripts: `GRANT ALL`, `ALL PRIVILEGES`, `ON *.*`, `WITH GRANT OPTION`, `SUPERUSER`, `CREATEROLE`, `FILE`, `xp_cmdshell` enabled, `pg_execute_server_program`, `COPY ... PROGRAM` rights.
  - DDL at runtime: migrations (Flyway/Liquibase/Alembic/EF/Prisma/Rails) run at application startup with the runtime account; `spring.jpa.hibernate.ddl-auto=update|create|create-drop` in production.
  - Host wildcards `'app'@'%'`; password equal to the user name.
- **Language hints:** Spring `spring.datasource.username`, `spring.flyway.user` · Django `DATABASES['default']['USER']` · Rails `config/database.yml` · Node `DATABASE_URL=postgres://postgres:...` · .NET `ConnectionStrings` `User Id=sa` · PHP `new PDO($dsn, 'root', ...)` · `docker-entrypoint-initdb.d/*.sql`.
- **Pass criteria:** a dedicated runtime account limited to the tables/statements the app needs; schema changes through a separate migration account; no OS-level DB capabilities.
- **Verify before reporting:** grants are often managed by DBAs outside the repo → if no grant script is visible and the user is not an obvious superuser, `not_verified` + assumption; `ddl-auto=update` only in a dev profile → `pass`. INJ-16 and AUTHZ-16 cite this as an amplifier — CFG-05 files the account/grant finding.
- **Secure pattern:** course SQL — `CREATE USER 'app'@'appserver' ...; GRANT SELECT ON app.* ...; GRANT INSERT, DELETE ON app.Purchase ...`; separate `app_migrator` used only by the migration job.
- **Insufficient fixes / anti-patterns:** least privilege as *the* SQLi fix (it only limits damage — prepared statements remain mandatory, INJ-01); separate schemas but the same superuser.
- **Rating hints:** impact amplifier — raise the impact of any injection finding; standalone Medium; High with an existing injection or OS-capable privileges.
- **Fix constraints (for remediation tasks):** enumerate every statement the app issues (repositories, native queries, jobs, migrations) before revoking; introduce a migration account; keep a broader local account in the dev profile; integration tests against a DB with the restricted grants.

### CFG-06 — Least-privilege process, container and deployment file permissions

- **Classification:** K3 Security Features / K* Environment · STRIDE E, T · CWE-250, CWE-269, CWE-732 · OWASP A05:2021 · *flaw* (deployment design) or *bug*
- **Tier:** P2 — amplifier (P1 bullets move to INFRA-10)
- **Course:** Lab 2.1: server started with `sudo java ...` → path traversal read and overwrote `/etc/shadow`; fix = least privilege **plus** filename validation ("removing capability ≠ removing vulnerability"). L04 P1 s.51-52: command injection in an app running as root = "remote root shell access … about as powerful as it can get". S06-15/16: Postfix — only the small master daemon runs as root. L10 library R10: the web app "should only get read access to the web resources on disk and write access to the logs". Lab 9/L09: key file readable only by the app's own user. Exam Q2d: a non-setuid binary runs injected commands with the invoking user's rights. Lab 8 Ch2 infrastructure fix: "run app as non-root in a locked-down container with read-only FS; egress filtering; seccomp/AppArmor".
- **Applies when:** the repo contains Dockerfiles, compose files, k8s/Helm manifests, systemd units, start scripts or IaC.
- **Look for:**
  - Dockerfile final stage without `USER` or with `USER root`/`USER 0`; `sudo`/`gosu root` in entrypoints; systemd `User=root` or no `User=`; run docs with `sudo java|node|python`.
  - Compose: `privileged: true`, `user: root`, `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `ALL`), `/var/run/docker.sock` mounts, `pid: host`, `network_mode: host`, `security_opt: [seccomp:unconfined, apparmor:unconfined]`.
  - Kubernetes: missing `runAsNonRoot: true`, `allowPrivilegeEscalation: true`, `privileged: true`, `hostPath`, `hostNetwork`, `hostPID`, no `readOnlyRootFilesystem`, `capabilities.add`; service accounts with cluster-admin bindings.
  - Root justified by ports < 1024 (use port mapping or `CAP_NET_BIND_SERVICE`).
  - Deployment-time permissions: `RUN chmod -R 777`, `chmod 666`, `umask 000` in entrypoints, code directories owned by the runtime user (`chown -R app /app`), key files/keystores/SQLite DBs copied world-readable or into served directories.
  - `[added]` Cloud workload identities (IAM roles) with `"Action": "*"`/`"Resource": "*"`.
- **Language hints:** Dockerfile `USER`, `COPY --chown`, `RUN chmod` · compose `user:`, `cap_add:` · k8s `securityContext` · systemd `User=`, `NoNewPrivileges=`, `ProtectSystem=` · Terraform `aws_iam_policy`.
- **Pass criteria:** the process runs as a dedicated unprivileged user; containers are non-root, unprivileged, without added capabilities or host mounts; code/web resources are read-only for the runtime user; secrets are readable only by it.
- **Verify before reporting:** the final stage of multi-stage builds and the base image's default user (`node` images run as root unless `USER node`; distroless `:nonroot`); manifests in another repo → `not_verified` + assumption. File permissions set **by application code at runtime** (`os.chmod`, `setWritable(true, false)`) → FILE-11; native-code privilege handling → MEM-15.
- **Secure pattern:** `RUN addgroup --system app && adduser --system --ingroup app app`, code owned by root, `COPY --chown=app:app` only for writable dirs, `USER app`; k8s `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities: {drop: [ALL]}`.
- **Insufficient fixes / anti-patterns:** dropping root while leaving the code vulnerability (Lab 2.1) — both must be reported (the code bug by its module); `USER app` followed by `sudo` in the entrypoint.
- **Rating hints:** impact amplifier: with any RCE, traversal or command injection → Critical; standalone Medium.
- **Fix constraints (for remediation tasks):** fix ownership of writable dirs (tmp, uploads, caches) for the new user; keep ports via mapping; keep health checks; smoke check: container starts, `id` is non-root, the app can write only its designated directories.

### CFG-07 — Framework and platform security defaults explicitly disabled or weakened

- **Classification:** K* Environment (framework issues) · STRIDE depends on the control · CWE-16, CWE-1188 · OWASP A05:2021 · typically a *bug* (explicit opt-out)
- **Tier:** P2 — opt-out inventory; owning modules rate most
- **Course:** L08 principle "Secure defaults; don't disable them" — Spring Security requires authentication and CSRF protection by default, Tomcat sets HttpOnly/Secure, Thymeleaf `th:text` escapes; "findings typically are explicit opt-outs: `permitAll()`, `csrf.disable()`, `http-only=false`, `th:utext`, verbose error props". L04 App s.16: "understand your frameworks / libraries and configure them correctly". S06-20 Secure by Default. L09: `csrf.disable()` is acceptable for a stateless API authenticated by the `Authorization` header — context matters. P3 s.42: SpotBugs found the CSRF-disable configuration.
- **Applies when:** a web, API, desktop or runtime framework with security settings is used.
- **Look for — inventory of opt-outs (record evidence; owner files the finding):**
  - CSRF off or exempted: Spring `.csrf(csrf -> csrf.disable())`, Django `@csrf_exempt`/middleware removed, Rails `skip_forgery_protection`, Laravel `VerifyCsrfToken::$except = ['*']`, ASP.NET `[IgnoreAntiforgeryToken]` → WEB-01/05.
  - CORS wide open: `allowedOrigins("*")`/`allowedOriginPatterns("*")` + credentials, `cors({origin: true, credentials: true})`, `CORS_ALLOW_ALL_ORIGINS=True` → WEB-02/07.
  - Security headers disabled: `.headers(h -> h.disable())`, `frameOptions().disable()`, `httpStrictTransportSecurity().disable()`, Rails `default_headers = {}` → WEB-11/12/13/14.
  - Authorization catch-alls: `anyRequest().permitAll()`, `web.ignoring()` for non-static paths, controller-wide `[AllowAnonymous]` → AUTHZ-03.
  - Cookie/session flags off: `server.servlet.session.cookie.http-only=false|secure=false`, Django `SESSION_COOKIE_SECURE=False`, PHP `session.cookie_httponly=0`, `session.use_only_cookies=0` → SESS-07, WEB-06 for SameSite.
  - Template auto-escaping off at engine level → XSS-03; XML parser features (DTDs, external entities) → INJ-08.
- **Look for — opt-outs without another owner (file here):**
  - PHP ini: `allow_url_include=On`, `allow_url_fopen=On` where includes use variables, `expose_php=On`, `enable_dl=On`, `disable_functions` emptied in a hardened image.
  - Django `ALLOWED_HOSTS = ['*']` with absolute URLs built from the Host header (password-reset poisoning) `[added]`; Rails `config.hosts.clear`.
  - ASP.NET `<pages validateRequest="false" enableViewStateMac="false">`, `<machineKey>` committed (→ DATA-02 for the key).
  - `[added]` Electron: `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `allowRunningInsecureContent: true`, `enableRemoteModule: true`, missing `setWindowOpenHandler`/navigation restrictions.
  - `[added]` Express without `helmet()` and with `x-powered-by` (Low; headers themselves → WEB).
- **Pass criteria:** no unjustified opt-out; each remaining opt-out is justified by the architecture (e.g. bearer-token API without cookies) and scoped narrowly.
- **Verify before reporting:** which filter chain/config applies to which paths; whether the app authenticates with cookies (then CSRF disable matters, Lab 8 Ch8) or only with an `Authorization` header (fine, L09).
- **Secure pattern:** keep framework defaults; narrow exceptions (one webhook path exempt from CSRF but protected by signature verification); Electron `contextIsolation: true`, `sandbox: true`, preload with a minimal `contextBridge` API.
- **Insufficient fixes / anti-patterns:** disabling a protection globally to make one integration work; re-implementing a disabled framework feature by hand.
- **Rating hints:** rated by the owning module; for settings filed here: Electron `nodeIntegration` + remote content → Critical (XSS → code execution); `allow_url_include=On` with variable includes → High; `ALLOWED_HOSTS=['*']` → Low–Medium.
- **Fix constraints (for remediation tasks):** re-enabling a default may break clients (forms need tokens, renderer code may use Node APIs) — adapt them in the same change; add a test proving the protection is active.

### CFG-08 — Perimeter components: TLS termination, forwarded headers and WAF reliance

- **Classification:** K2 API Abuse (wrong security assumptions) / K* Environment · STRIDE S, E, I · CWE-693, CWE-348, CWE-290, CWE-319 · OWASP A05:2021, A04:2021 · typically a *flaw*
- **Tier:** P2 — topology knowledge; config mostly outside repo
- **Course:** L01/s20-22: network security devices (WAF, IPS) "cannot detect all attack variations"; reactive approaches "are signs of poor software security practice"; acceptable only as defense in depth on top of an SDL, never "the only security measure". L11 slide 14 notes: a WAF in front of an SQLi-vulnerable app "may impede" — not a fix; evasion and attacks from another compromised internal system remain. L04 App s.20/25: WAF virtual patching only bridges until the real patch. Lab 8 Ch4: the WAF's pre-authentication trusted backend-set `LOGON=ok`/`MOD_BUT_Username` cookies; CRLF injection forged them → admin. S06-8/9: TLS only at the edge with "communication ... in the clear" internally is a single layer. L08/L09: HTTPS with HTTP→HTTPS redirect (web) or HTTPS only (API). L03/s11 (K2): reverse DNS as access control is a wrong assumption.
- **Applies when:** the system is deployed behind reverse proxies, load balancers, ingress controllers, API gateways, CDNs or WAFs, or terminates TLS itself.
- **Look for:**
  - Where TLS terminates and what crosses the network in cleartext behind it: ingress/LB/proxy configs (`nginx.conf`, Ingress `tls:`, Traefik, HAProxy, ALB listeners in Terraform) with `proxy_pass http://` to app hosts on other machines, service mesh mTLS disabled (`PeerAuthentication` `PERMISSIVE`/`DISABLE`). Protocol/cipher details → CRYPTO-02; redirect/HSTS behaviour → WEB-08/WEB-11.
  - Forwarded-header trust: Express `app.set('trust proxy', true)` (any hop), Spring `server.forward-headers-strategy=native|framework` without `server.tomcat.remoteip.internal-proxies`, Django `USE_X_FORWARDED_HOST=True`/`SECURE_PROXY_SSL_HEADER` without a stripping proxy, Rails `trusted_proxies`, ASP.NET `ForwardedHeadersOptions` with `KnownProxies`/`KnownNetworks` cleared, Werkzeug `ProxyFix(x_for=N)` larger than the real hop count; proxies that pass client-supplied `X-Forwarded-*`/identity headers through (`proxy_pass_request_headers` without `proxy_set_header` overrides). Identity or authorization derived from such headers → AUTHN-08/AUTHZ-13.
  - WAF/gateway as the fix: README/ADR/comments "protected by the WAF/gateway" for code paths that lack validation/authorization; ModSecurity/AWS WAF/Cloudflare rules targeting a known code-level vulnerability (keyword blocks like `UNION SELECT`) with no code fix; gateway-only authentication with services trusting all internal calls.
  - Pre-authentication or identity propagation between proxy and app via unsigned headers/cookies (Lab 8 Ch4).
- **Language hints:** nginx `proxy_set_header`, `real_ip_header`, `set_real_ip_from` · Apache `RemoteIPHeader`, `RemoteIPTrustedProxy` · k8s Ingress annotations · Istio `PeerAuthentication` · Express/Spring/Django/Rails/ASP.NET settings above.
- **Pass criteria:** the application enforces its own controls; perimeter devices are documented as an additional layer; forwarded headers are trusted only from known proxies and overwritten at the edge; sensitive internal hops are encrypted or explicitly risk-accepted.
- **Verify before reporting:** most perimeter config lives outside the repo → `not_verified` + assumption, but still flag in-repo settings that trust any hop; for WAF reliance, the underlying code bug is filed by its module — CFG-08 files the design flaw "WAF used as the fix" only when the repo/docs show that intent.
- **Secure pattern:** explicit trusted-proxy lists; edge overwrites `X-Forwarded-For`/`X-Forwarded-Proto`; signed identity propagation (Lab 8 Ch4 fix: sign the pre-auth cookies or use opaque server-side session IDs); WAF as monitoring and temporary virtual patch while the code is fixed.
- **Insufficient fixes / anti-patterns:** WAF keyword rules instead of prepared statements; "internal = trusted"; trusting the left-most `X-Forwarded-For` value.
- **Rating hints:** per NIST 800-30, a WAF in front of a real vulnerability lowers likelihood at most to Medium — it never makes a finding disappear; any-hop proxy trust enabling IP-restriction or rate-limit bypass → Medium; header-based pre-auth forgery → Critical.
- **Fix constraints (for remediation tasks):** configure the real hop count/proxy addresses so redirects, secure cookies and client-IP logging keep working; regression test with spoofed `X-Forwarded-For`/`X-Forwarded-Proto` → no privilege or scheme change.

### CFG-09 — Compiler, interpreter and runtime flags that remove or weaken security

- **Classification:** K* Environment (insecure compiler optimization; runtime settings) · STRIDE E, T, I · CWE-14, CWE-295, CWE-1188 · OWASP A05:2021 · typically a *bug*
- **Tier:** P2 — global TLS-off flags severe but uncommon
- **Course:** L03/s19 (K*): "the developer overwrites sensitive data in memory, but the compiler removes this write operation to optimize the code" — the environment (compiler, runtime) can silently remove security code. L02/s13: turn on compiler and OS security features, never ignore warnings. L07/S06-20: JSSE defaults are secure; don't override them. Generalisation to interpreters and runtime switches is `[derived]`/`[added]`.
- **Applies when:** always (managed runtimes, interpreters, native builds, start scripts, container `ENV`).
- **Look for:**
  - Security checks written as assertions, which optimisation/production settings remove: Python `assert user.is_admin` (removed by `python -O`/`PYTHONOPTIMIZE` — check Dockerfile `ENV`/`CMD`), Java `assert` (disabled unless `-ea`, i.e. never runs in production), C/C++ `assert()` with `-DNDEBUG`, PHP `assert()` with `zend.assertions=-1` (production default), Rust `debug_assert!`, Swift `assert` in `-O` builds, Node `console.assert` (never throws).
  - Runtime switches that disable TLS verification or security features globally in deployment config: `NODE_TLS_REJECT_UNAUTHORIZED=0`, `NODE_OPTIONS=--insecure-http-parser`, `PYTHONHTTPSVERIFY=0`, empty `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`, `GIT_SSL_NO_VERIFY=1`, `GODEBUG=x509sha1=1,tlsrsakex=1`, Java `-Djdk.internal.httpclient.disableHostnameVerification=true`, `-Dhttps.protocols=TLSv1`, `-Djava.security.properties=` overriding `jdk.tls.disabledAlgorithms`, `-Dcom.sun.jndi.ldap.object.trustURLCodebase=true`/`com.sun.jndi.rmi.object.trustURLCodebase=true` (remote class loading, Log4Shell enabler), `-Xverify:none`/`-noverify`; .NET `AppContext.SetSwitch("Switch.System.Net.DontEnableSchUseStrongCrypto", true)`; Deno `--allow-all`/`-A` in production.
  - Native code: dead-store elimination of secret wiping, disabled stack protector/FORTIFY/PIE/RELRO, suppressed warnings → owned by MEM-12, MEM-14, MEM-16 (note a pointer if MEM is not applicable but such flags appear in the build).
- **Language hints:** Dockerfile `ENV`, `CMD`, `ENTRYPOINT`; `JAVA_OPTS`/`JAVA_TOOL_OPTIONS`; `NODE_OPTIONS`; `php.ini-production`; `Cargo.toml [profile.release]`; Xcode build settings; CI job `env:` blocks.
- **Pass criteria:** no security decision relies on assertions; no production start script/image/env enables a flag that disables verification, sandboxing or secure defaults.
- **Verify before reporting:** flags only in dev/test scripts → `pass`; whether the assert-based check is the only enforcement on that path; whether a private CA is the reason for disabled verification (then the fix is a trust store, not acceptance).
- **Secure pattern:** explicit checks that survive optimisation (`if (!user.isAdmin()) throw new AccessDeniedException(...)`, Rust `assert!`, Swift `precondition`/`guard`); `NODE_EXTRA_CA_CERTS`/truststores for private CAs instead of disabling verification.
- **Insufficient fixes / anti-patterns:** "assertions are enabled in our test environment"; disabling verification "only for the internal service".
- **Rating hints:** assertion-only authorization or validation removed in production → High (complete bypass); global TLS verification off in production → High (MITM); JNDI `trustURLCodebase=true` → Critical if any JNDI lookup is attacker-influenced.
- **Fix constraints (for remediation tasks):** replace assertions with explicit checks of identical semantics; remove flags and configure trust stores; regression: unit test that the check also fails with assertions disabled (`python -O`, no `-ea`).

### CFG-10 — Known-vulnerable and outdated components

- **Classification:** K* Environment · STRIDE depends on the CVE · CWE-1104, CWE-1395 · OWASP A06:2021 · typically a *bug* (operations issue)
- **Tier:** P1 — known critical CVEs in lockfile
- **Course:** L04 App s.24-25: affects all layers (OS, web/app server, DBMS, frameworks, libraries); check a component's **security history** before choosing it ("software that had many security issues in the past will likely have several in the future"); monitor advisories; **patch quickly** (a 1:1 test system helps); bridge gaps without a patch via WAF/IDS rules and more log inspection; periodic Nessus/OpenVAS scans. L01/s11, s16: Code Red and WannaCry patches were available a month before the attacks. Lab 8 Ch5: Tomcat 7.0.8.
- **Applies when:** always (third-party dependencies, base images, runtimes).
- **Look for:**
  - Manifests + lockfiles: `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile`, `package.json` + `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, `requirements*.txt`/`Pipfile.lock`/`poetry.lock`/`uv.lock`, `go.mod`/`go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `*.csproj`/`packages.lock.json`, `pubspec.lock`, `Podfile.lock`, `Package.resolved`.
  - Base images and runtimes: `FROM node:12`, `python:2.7`, `openjdk:8`, `tomcat:7`, `php:5.6`; `engines.node`, `<java.version>`, `python_requires`, `TargetFramework netcoreapp2.1` (EOL → no more patches).
  - Vendored copies: `static/js/jquery-1.x.min.js`, `lib/*.jar`, `third_party/`, copied C sources with their version headers.
  - `[added]` Well-known vulnerable ranges recognisable offline (verify exact ranges before reporting): log4j-core 2.0-beta9–2.14.1 (Log4Shell), Spring Framework < 5.3.18/5.2.20 on JDK 9+ (Spring4Shell), Struts2 S2-045/S2-057 ranges, jackson-databind 2.9.x with default typing, commons-collections 3.2.1 with untrusted deserialization, lodash < 4.17.21, minimist < 1.2.6, jQuery < 3.5.0, PyYAML < 5.4 with `load`, OpenSSL 1.0.1–1.0.1f (Heartbleed).
- **Tools:** follow hunting step 4 (offline-only scanners that are already installed; otherwise manual matching). Commands for developers (`verification_commands`): `npm audit --omit=dev`, `pnpm audit --prod`, `yarn npm audit --environment production`, `pip-audit -r requirements.txt --no-deps --disable-pip`, `mvn org.owasp:dependency-check-maven:check`, `./gradlew dependencyCheckAnalyze`, `govulncheck ./...`, `cargo audit`, `bundle audit check --update`, `composer audit --locked`, `dotnet list package --vulnerable --include-transitive`.
- **Pass criteria:** no dependency with a known vulnerability in a reachable code path; supported runtime and base image versions; an update process exists (`[added]` Dependabot/Renovate config, CI audit step).
- **Verify before reporting:** dev/test-only dependencies (`devDependencies`, Maven `test` scope) are lower risk; transitive versions may be overridden (`dependencyManagement`, `overrides`, `resolutions`) — use the lockfile; reachability (is the vulnerable function/feature used?). Without a lockfile, resolved transitive versions are `not_verified`. One finding per component (list all CVEs), not one per CVE.
- **Secure pattern:** maintained versions, lockfile-driven builds, automated update PRs, CI audit gate.
- **Insufficient fixes / anti-patterns:** a WAF rule/virtual patch as permanent solution (only a bridge, App s.25); pinning old versions "for stability" without tracking advisories.
- **Rating hints:** known RCE in a reachable framework (Log4Shell, Spring4Shell, Struts) → Critical; CVE in unused functionality → Low/Info; EOL runtime/base image → Medium (no future patches).
- **Fix constraints (for remediation tasks):** upgrade within compatible ranges (patch/minor) first; major upgrades only when required, flagged with `breaking_change_risk` and changelog notes; update lockfiles with the package manager, never by hand; run the full build and test suite.

### CFG-11 — Dependency integrity: lockfiles, pinning, sources and typosquatting

- **Classification:** K* Environment (CI/CD and supply chain) · STRIDE T, E · CWE-829, CWE-494, CWE-1357 · OWASP A08:2021 · *flaw* (build design) or *bug*
- **Tier:** P2 — needs a supply-chain attacker; lockfile check fast
- **Course:** L01/s9-17: "supply chain attack (e.g. SolarWinds)" — all customers of the provider became attackable. L10 lists "compromising the code repository" among the attack points; FunnyMoney treats the integrity of the app code as an asset (T2/T16: modified apps distributed through spoofed links). Everything below is `[added]`.
- **Applies when:** the project uses a package manager, container base images or downloads build inputs.
- **Look for:**
  - Applications without a committed lockfile; CI ignoring it (`npm install` instead of `npm ci`, `yarn install` without `--frozen-lockfile`/`--immutable`, `pip install -r` without `--require-hashes`, `bundle install` without `BUNDLE_FROZEN`).
  - Unbounded versions: `*`, `latest`, `>=`, `x`, Maven `LATEST`/`RELEASE`, ranges `[1.0,)`; git dependencies on branches (`git+https://...#main`); tarballs/URLs over `http://`.
  - Registries: `--extra-index-url` (dependency confusion), `.npmrc`/`pip.conf`/`nuget.config` sources over HTTP or unknown hosts, internal package names without scope or registry pinning, Gradle `jcenter()`/`mavenLocal()` in CI, Maven `<repository>` over HTTP, Composer `minimum-stability: dev`.
  - Install-time code: own `preinstall`/`postinstall` scripts running `curl | sh`; Dockerfile/CI `curl ... | bash`, `wget ... && sh`, `ADD https://...` without checksum verification.
  - Suspicious names (typos of popular packages: `reqeusts`, `crossenv`, `jeIlyfish`) and known-compromised versions (`event-stream@3.3.6`, `ua-parser-js@0.7.29`).
  - Integrity data: `go.sum` present, npm `integrity` fields, Gradle `verification-metadata.xml`, pip hashes; base images pinned by tag and ideally digest (`FROM image@sha256:`).
- **Language hints:** npm/yarn/pnpm · pip/poetry/uv · Maven/Gradle · Go modules (`replace` to forks) · Cargo (`[patch]`, git deps) · Bundler (`git:` sources) · Composer · NuGet.
- **Pass criteria:** lockfiles committed and enforced in CI; dependencies only from trusted registries over HTTPS; no suspicious names; base images and downloaded tools pinned and checksummed.
- **Verify before reporting:** libraries often deliberately omit lockfiles (note, don't fail); dependency confusion requires private package names that could resolve publicly.
- **Secure pattern:** `npm ci`, `pip install --require-hashes -r requirements.txt`, `bundle config set frozen true`, Gradle dependency verification, `FROM eclipse-temurin:21-jre@sha256:...`, checksum check of downloaded binaries.
- **Insufficient fixes / anti-patterns:** pinning only direct dependencies; "we trust the registry".
- **Rating hints:** typically Low–Medium (likelihood depends on a supply-chain attacker); a confirmed malicious or typosquatted package → Critical.
- **Fix constraints (for remediation tasks):** generate the lockfile from the currently resolved versions (no upgrades in the same change); switch CI to the frozen install mode; no functional change; regression: clean CI build with frozen install succeeds.

### CFG-12 — Deprecated and dangerous APIs, EOL runtimes and suppressed warnings

- **Classification:** K6 Code Quality (deprecated code) / K2 API Abuse (dangerous functions) · STRIDE depends · CWE-477, CWE-242, CWE-676 · OWASP A06:2021 · typically a *bug*
- **Tier:** P3 — inventory; exploitation owned by other modules
- **Course:** L03/s17: deprecated classes and functions "should no longer be used for various reasons ... but also due to security defects!" — "Always try to get rid of the deprecated component by replacing it"; examples: Java `Thread` methods, C `gets()` → `fgets()`/`getline()`. L03/s10: some functions "simply can't be used in a secure fashion". L03/s17 notes: compiler warnings "are easily ignored (which you never should do, warnings nearly always make sense!)". Lab 5.6: deprecated single-argument `parse_str($query)` let an attacker inject arbitrary PHP variables.
- **Applies when:** always.
- **Look for:**
  - Java: `Thread.stop/suspend/resume`, `Runtime.runFinalizersOnExit`, reliance on `SecurityManager` (deprecated for removal), `finalize()`.
  - JavaScript/Node: `new Buffer(n)`/`Buffer(n)` (uninitialised memory on old Node), `crypto.createCipher`/`createDecipher` (no IV, MD5-based KDF), `escape`/`unescape`, `document.write`.
  - Python: `yaml.load` without `Loader` (old PyYAML), `ssl.wrap_socket`, `ssl.PROTOCOL_TLSv1`, `imp`, `asyncore`, Python 2 runtime.
  - PHP: `mysql_*`, `ereg*`, `create_function`, `each`, single-argument `parse_str`, `extract($_GET|$_POST)`, `assert($string)`, `mcrypt_*`.
  - .NET: `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `WebClient`, `RNGCryptoServiceProvider` replaced by `RandomNumberGenerator`.
  - Ruby: `URI.escape`, `YAML.load` on untrusted input with old Psych.
  - Suppressed warnings on security-relevant code: `@SuppressWarnings("deprecation")`, `-Xlint:-deprecation`, `-nowarn`, `#pragma warning disable`, `// eslint-disable-next-line no-eval`, `# nosec`, `# noqa: S`, `@SuppressFBWarnings`, `//NOSONAR`.
  - C/C++ banned functions (`gets`, `strcpy`, `sprintf`, ...) → MEM-04 (note only).
- **Language hints:** see lists above.
- **Pass criteria:** no deprecated-for-security or dangerous API on reachable paths (or justified with compensating controls); warnings are not globally suppressed.
- **Verify before reporting:** whether the deprecation is security-relevant (renamed API → Info at most) and whether attacker data reaches the call. Exploitation via the API (deserialization, eval, injection) is rated by INJ (INJ-06/07); this check records the deprecated/dangerous API inventory and the replacement.
- **Secure pattern:** documented successors (`fgets`, `Buffer.alloc`, `crypto.createCipheriv`, `yaml.safe_load`, `SSLContext.wrap_socket`, two-argument `parse_str($q, $out)`, `System.Text.Json`, `RandomNumberGenerator`).
- **Insufficient fixes / anti-patterns:** suppressing the warning instead of replacing the API.
- **Rating hints:** deprecated-for-security API on a reachable path → Low–Medium (higher when the owning module confirms exploitation); suppression alone → Info.
- **Fix constraints (for remediation tasks):** replace with the successor keeping semantics (e.g. `Buffer.alloc` zero-fills — check hot paths); add a unit test for the touched code path.

### CFG-13 — CI/CD pipeline security and separation of deployment privileges

- **Classification:** K* Environment (CI/CD and supply chain) · STRIDE T, E, I, R · CWE-78, CWE-829, CWE-250, CWE-269 · OWASP A08:2021 · *flaw* (pipeline design) or *bug*
- **Tier:** P1 — pull_request_target and injection (→ INFRA-01/02)
- **Course:** S06-18 Separation of Privileges in the SDLC: "developers must not deploy to production. Development → testing and approval → deployment are done by different people or teams"; review question "In CI/CD config, can a developer push straight to production without review or approval?". L10: "compromising the code repository" as an attack point; L01 supply-chain attacks. Workflow-specific attacks are `[added]`.
- **Applies when:** CI/CD configuration is in the repo (`.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`, `.circleci`, `bitbucket-pipelines.yml`).
- **Look for (GitHub Actions):**
  - `on: pull_request_target` (or `workflow_run`) combined with `actions/checkout` of `${{ github.event.pull_request.head.sha }}`/`head.ref` followed by build/test/scripts of the PR code ("pwn request").
  - Untrusted expressions interpolated into `run:` or `script:` (actions/github-script): `${{ github.event.issue.title }}`, `.issue.body`, `.pull_request.title`, `.pull_request.body`, `.comment.body`, `.review.body`, `github.head_ref`, `.head_commit.message`, `.commits[*].message` — script injection; also when written to `$GITHUB_ENV`/`$GITHUB_OUTPUT`.
  - Missing top-level `permissions:` (token may default to write) or `permissions: write-all`; `contents: write`, `packages: write`, `id-token: write` on jobs that don't need them.
  - Third-party actions referenced by tag/branch (`uses: org/action@v3`, `@main`) instead of a full commit SHA.
  - Secrets available to steps that run untrusted code; `echo ${{ secrets.X }}`; `set -x` around secret use; `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`; `runs-on: self-hosted` in public repos; cache/artifact sharing from untrusted to privileged workflows.
  - Production deploy on push to the main branch without `environment:` protection (required reviewers) → separation-of-privileges finding.
- **Look for (others):** GitLab protected variables exposed to fork MR pipelines, over-scoped `CI_JOB_TOKEN`, `eval "$CI_COMMIT_MESSAGE"`; Jenkins Groovy interpolation `sh "deploy ${params.BRANCH}"`, script-security sandbox disabled; Azure/CircleCI equivalents. Literal secrets in pipeline files → DATA-04.
- **Language hints:** safe pattern for untrusted values: `env: TITLE: ${{ github.event.pull_request.title }}` and `run: echo "$TITLE"`.
- **Pass criteria:** untrusted input is never interpolated into shell code; PR code never runs with secrets or write tokens; tokens least-privilege; third-party actions pinned; production deployment gated by an approval the author cannot give alone.
- **Verify before reporting:** branch protection, environment reviewers and default token permissions are repository settings outside the repo → `not_verified` + assumption; a `pull_request_target` workflow that only labels/comments without checking out PR code is fine.
- **Secure pattern:** split `pull_request` (unprivileged build/test) and `workflow_run` (privileged, consumes validated artifacts); top-level `permissions: contents: read`; `uses: actions/checkout@<40-char SHA> # v4.x`; `environment: production` with required reviewers.
- **Insufficient fixes / anti-patterns:** quoting `"${{ ... }}"` inside `run:` (the expression is substituted before the shell parses it); "only maintainers open PRs" in public repos.
- **Rating hints:** pwn request or script injection with secrets/write token in a public repo → High/Critical (supply-chain compromise); missing approval gate → Medium (insider or compromised developer account).
- **Fix constraints (for remediation tasks):** keep all pipeline functions (tests, releases, deployments); pin SHAs with a version comment; validate on a branch before merging (or with `actionlint` if available to the developer).

### CFG-14 — Container images and infrastructure-as-code exposure

- **Classification:** K* Environment · STRIDE I, T, E, D · CWE-1327, CWE-668, CWE-16 · OWASP A05:2021 · *flaw* or *bug*
- **Tier:** P1 — public data stores and buckets (→ INFRA-11)
- **Course:** S06-21: "Install only necessary software on production systems, with no unnecessary exposed services"; "use packet-filtering firewalls so internal services are not exposed to the Internet"; review question "Does the service bind to `0.0.0.0` when it should listen on localhost or an internal interface only?". L10 library R4 "Only TCP ports 22 / 443 are reachable from the outside". S06-8/9: harden the "hidden" internal components too. Lab 8 Ch2: read-only file system and egress filtering would have blocked the reverse shell. Container/IaC specifics are `[added]`.
- **Applies when:** Dockerfiles, compose files, Kubernetes/Helm manifests or Terraform/CloudFormation/Bicep/Pulumi code are present.
- **Look for:**
  - Images: `FROM *:latest` or untagged, full OS images with compilers/shells/package managers in the runtime stage (no multi-stage build), `apt-get install` of `openssh-server`, `netcat`, debugging tools, `EXPOSE 22`, `COPY . .` including `.git`.
  - Compose: data stores published on all interfaces (`"3306:3306"`, `"5432:5432"`, `"6379:6379"`, `"27017:27017"`, `"9200:9200"`), internal services bound to `0.0.0.0` that should be internal (`server.address`, `app.listen(port, '0.0.0.0')` for admin listeners).
  - Kubernetes: `Service type: LoadBalancer|NodePort` for internal components, `hostPort`, no `NetworkPolicy` (no egress restriction), no resource limits (D).
  - Terraform/CloudFormation: security groups `0.0.0.0/0` on 22/3389/3306/5432/6379/9200, `publicly_accessible = true` (RDS), S3 `acl = "public-read"`/`block_public_acls = false`, `encrypted = false`/`storage_encrypted = false`.
- **Language hints:** Dockerfile · compose · k8s YAML/Helm `values.yaml` · Terraform `*.tf` · CloudFormation YAML · Bicep.
- **Pass criteria:** minimal runtime images; only required ports exposed; data stores and admin interfaces not publicly reachable; IaC denies by default and encrypts storage; egress restricted where feasible.
- **Verify before reporting:** compose files are frequently dev-only (README/CI deploy target); cloud firewalls or private networks may exist elsewhere → assumption. Secrets inside these files → DATA-04; container user/capabilities → CFG-06.
- **Secure pattern:** multi-stage builds with slim/distroless runtime; `ports: ["127.0.0.1:5432:5432"]` for local development or no published port; private subnets; NetworkPolicies with default deny; `readOnlyRootFilesystem: true`.
- **Insufficient fixes / anti-patterns:** relying on an unusual port number; "the DB password protects it" while the DB is Internet-reachable.
- **Rating hints:** publicly reachable DB/cache without authentication → Critical; with authentication → Medium; dev-only compose port → Info.
- **Fix constraints (for remediation tasks):** keep local developer access (`127.0.0.1:` bindings); keep runtime dependencies in multi-stage builds; smoke test: image builds, container starts, health check passes.

## Course lessons & pitfalls (quick reference)
- Misconfiguration happens even in course code: Marketplace v03–v06 shipped dev settings, Lab 9 still had CORS `*` and a hard-coded JWT key — always check the production profile, never assume defaults are on.
- Frameworks are "not necessarily secure by default"; most findings are explicit opt-outs (`csrf.disable()`, `permitAll()`, `http-only=false`, verbose error properties) (App s.16, L08).
- Dev settings must be removed for production — "Don't forget to remove the four lines and to rename the error templates" (L08).
- Least privilege limits damage but does not remove the vulnerability (Lab 2.1: complete fix = least privilege **and** validation) — both get reported.
- Least privilege (minimal rights → limit damage) ≠ separation of privileges (no single person can act and conceal) (S06-17 notes); developers must not deploy to production on their own (S06-18).
- Remove sample apps and default content: Tomcat `/examples` became the execution context for the uploaded web shell (Lab 8 Ch5); no default passwords (S06-20).
- Several "minor" issues combine into a compromise (Lab 5.6: backup file + deprecated `parse_str` + typo bug).
- Patch quickly — Code Red and WannaCry patches existed a month earlier (L01); a component's security history predicts its future (App s.24).
- Replace deprecated components and never ignore compiler warnings (L03/s17); the environment can remove security code (insecure compiler optimization, L03/s19).
- WAF/IPS are reactive, defense in depth only; a WAF "may impede" → at most Medium likelihood, never the fix (L01, L11).
- "Don't make security assumptions": a control not visible in the repo is absent — record it as an assumption instead of inventing it (L10 slide 63 notes).
- Version disclosure alone is rated Low by the course (S06-6) — don't inflate configuration findings.
- Auditors stay offline and read-only: list scanner commands for developers instead of running networked tools.

## Boundaries
- Error-detail settings, error pages, stack traces → **ERR-02/ERR-03**; log *content* and secrets in logs → **ERR-04**/**DATA-11** (CFG-01 covers debug mode, dev servers, developer tooling and log-level/diagnostic switches).
- The application's own hard-coded/default/backdoor credentials → **AUTHN-05**; secret values in config, `.env`, CI, container and IaC files → **DATA-01..04**; leftover backup/dump files → **DATA-12**; diagnostic output disclosing secrets → **DATA-15**.
- Authorization of admin/management interfaces → **AUTHZ-14**; deny-by-default rules → **AUTHZ-03**; least-privilege DB account as authorization defense in depth → **AUTHZ-16**/**INJ-16** cite CFG-05.
- File permissions set by application code at runtime, web-root scope and directory listings → **FILE-11**/**FILE-12**; internal endpoints trusting network position → **FILE-10**.
- CSRF, CORS, security headers, HTTPS redirect and HSTS → **WEB** (WEB-01..14); TLS versions, cipher suites, certificate validation → **CRYPTO-01/02**; session cookie flags, session lifetime and token handling → **SESS** (SESS-07, SESS-09).
- Identity or authorization derived from forwarded headers → **AUTHN-08**/**AUTHZ-13** (CFG-08 covers the proxy/WAF configuration and topology).
- Native compiler hardening, secret wiping, banned C functions → **MEM-04/12/14/16**.
- Design-level least privilege of roles/admin functions, four-eyes workflows, trust in other systems → **DESIGN**.
- Mobile manifests, `Info.plist`/ATS, mobile build variants and app-embedded secrets → **MOB**.
