---
id: INJ
title: Interpreter Injection
version: 1.1
applies_when: Any code that passes data to an interpreter or parser - SQL/NoSQL databases, OS shells and processes, code/expression/template engines, XML/LDAP/XPath processors, HTTP headers, log files or deserializers.
course_refs: L01 s15, s20-22; L03 s3-4, s9; L04 P1 s11-59, P3 s38-44, App s9, s29-30, s49-57; L08 Marketplace v01-v03 (prepared statements, JPA, least-privilege DB user, error leakage); L09 s7; L11 s14; Lab 2 attacks 1, 8; Lab 3.1-3.5; Lab 4.1; Lab 5.6; Lab 8 Ch2, Ch4; Exam Q2c-d, Q4b-c
standards: OWASP A05:2025 Injection (A03:2021), A08:2025 Software or Data Integrity Failures (A08:2021, deserialization), A02:2025 Security Misconfiguration (A05:2021, XXE); OWASP ASVS 5.0 V1 (Encoding and Sanitization), V15.3 (prototype pollution); CWE-74, CWE-89, CWE-78, CWE-94, CWE-611, CWE-113, CWE-117, CWE-502, CWE-1321
---

# Interpreter Injection

## Mindset
Injection occurs "when an application accepts data (from a user or another system), which is then
interpreted" — by a DBMS, the OS shell, a code/expression/template engine, an XML parser, the HTTP layer —
so that attacker data changes the semantics of the command (L04 P1 s11, s15). The root cause is always the
same: interpreter input is assembled by **string concatenation** with untrusted data (L04 P1 s12; L03 s4).
The course ranks defenses per sink: **prepared statements** are "the fundamentally right approach" for SQL
(validation alone fails for legitimate `'` as in O'Brian); for OS commands, **don't call the OS**, else
strict allowlisting plus least privilege; for XML, **configure the parser** to reject external entities and
prefer JSON; for headers, block CR/LF (L04 P1 s44, s52, s59; App s57; L08 v02). Impact is "usually very
high" — Heartland went from SQL injection to OS commands to 134 million stolen cards (L04 P1 s11; L01 s15).
Concatenation into an interpreter is a **security bug even when it is not exploitable today** (e.g. an
`int` parameter), because later changes turn it into a vulnerability (L08 v02).

## Hunting method
1. **Enumerate sinks per interpreter** using the language profiles (`reference/languages/*.md` sections
   "SQL / NoSQL", "OS command execution", "Code evaluation / expression languages / templates (SSTI)",
   "Deserialization", "XML parsing (XXE)") and the grep lists in each check. Include framework-specific
   data-access APIs (JdbcTemplate, EntityManager, Spring Data `@Query`, MyBatis, Knex, SQLAlchemy `text`):
   SAST tools missed exactly these in the course demo (L04 P3 s42).
2. **Classify each sink call:** constant command/query with bound parameters or argument arrays (safe)
   vs constructed string (concatenation, interpolation, `format`, builders with raw fragments).
3. **Trace constructed values back to sources:** request data, other systems, files, headers, and data
   read back from the DB/cache (second order). Note validators on the way (rate their quality in VAL).
4. **Check engine configuration:** XML parser features, deserializer type handling, template/EL context,
   shell usage, multi-statement mode, DB account privileges, process user.
5. **Decide exploitability:** string vs numeric context, typed parameters, framework auto-binding,
   platform defaults (e.g. CR/LF rejected by the HTTP stack). Concatenated but not exploitable today →
   report as security bug (Low) per L08 v02.
6. **Record** pass / fail / partial / na / not_verified per check with `file:line`, the source → sink
   flow, a short illustrative test string, and the fix (report format as in L04 P3 s43-44).

Note: API and library names in "Language hints" are auditor aids, not course content, unless the
**Course** bullet cites them.

## Checks

### INJ-01 — SQL built by concatenation (prepared statements)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, I, E (D) · CWE-89 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — SQLi core, grep-able, CWE #2
- **Course:** L04 P1 s12-44 (root cause "puts together SQL queries with string concatenation"; login bypass `' OR ''='` s15; error-based detection with `'` s16-18; UNION extraction s19-27; numeric contexts need no quote s27; stacked queries via `executeBatch()` s28-29; INSERT injection creating an admin row s30-31; fix s44: "never build SQL queries with string concatenation … use prepared statements", input validation secondary because of `O'Brian`); L08 v01→v02 (JdbcTemplate concatenation in `findById`, `findByDescription`, `PurchaseRepository.save`; fix with `?` placeholders and the wildcard in the bound value `"%" + description + "%"`; `findById(int)` is "only a security bug" but must be fixed; after the fix the payload is stored literally → verify in the DB); L04 P3 s38, s41-44 (Fortify missed the Spring JDBC SQLi; SpotBugs "Potential JDBC Injection"; LLM finding `ProductRepository.java:31`); L04 App s29-30 (REST path segment `/users/2` used in SQL); L01 s15 (Heartland); Lab 3.1-3.3 (login bypass, UNION, blind boolean oracle); Exam Q4c (`getHotels`: `City LIKE '%"+city+"%' AND Price <= "+price`; prevention: prepared statements, because the SQL structure is precompiled and input is bound as data).
- **Applies when:** the project talks to a relational database (driver, JDBC/ODBC, ORM).
- **Look for:**
  - SQL keywords in string literals joined with variables via `+`, `.`, `||`, `concat`, template literals, f-strings, `%`/`.format`, `String.format`, `sprintf`, `StringBuilder.append`, `fmt.Sprintf`.
  - Quote-wrapped injection points `'" +`, `+ "'`, `'%" +`, `+ "%'` and unquoted numeric contexts `id=" + x`, `>= " + x`, `LIMIT " + n`.
  - Execute APIs receiving a non-constant SQL string: `Statement.executeQuery/execute/executeUpdate/addBatch`, `JdbcTemplate.query/queryForObject/queryForList/update/execute`, `cursor.execute(sql)`, `db.query(sql)`, `mysqli_query`, `$pdo->query`, `db.Query(sql)`, `new SqlCommand(sql)`.
  - Multi-statement capability that enables stacked queries (`executeBatch` with built strings, `allowMultiQueries=true`, `multipleStatements: true`, `mysqli_multi_query`).
  - Authentication done inside SQL (`WHERE user='…' AND password='…'` + "rows returned ⇒ logged in").
  - Sources beyond form fields: path variables, JSON fields, cookies, headers.
- **Language hints:**
  - Java/Kotlin: `createStatement()` + `executeQuery("…" + x)`, `jdbcTemplate.query("…" + x, …)`; safe: `prepareStatement("… = ?")` + `setString/setInt`, `jdbcTemplate.query("… = ?", mapper, x)`, `NamedParameterJdbcTemplate` with `:name`.
  - JS/TS (Node): `` db.query(`SELECT … ${x}`) ``, `connection.query("… '" + x + "'")`, mysql `multipleStatements: true`; safe: `query("… = ?", [x])` (mysql2), `$1` placeholders (pg).
  - Python: `cursor.execute(f"…{x}")`, `cursor.execute("… %s" % x)`, `.format(`; safe: `cursor.execute("… = %s", (x,))` / `?` for sqlite3 (the tuple argument, not the `%` operator).
  - PHP: `mysqli_query($c, "… '$x'")`, `$pdo->query("… " . $_GET['x'])`, `mysqli_multi_query`; safe: `$pdo->prepare("… = ?")->execute([$x])`, `mysqli_prepare` + `bind_param`.
  - Go: `db.Query("… " + x)`, `db.Exec(fmt.Sprintf("… %s", x))`; safe: `db.Query("… = ?", x)` / `$1`.
  - C#: `new SqlCommand("… " + x)`, `$"… {x}"` assigned to `CommandText`; safe: `cmd.Parameters.Add("@x", SqlDbType.NVarChar).Value = x`.
  - Ruby: `connection.execute("… #{x}")`, `where("name = '#{x}'")`; safe: `where(name: x)`, `where("name = ?", x)`.
  - C: `sprintf(q, "… '%s'", x); mysql_query(conn, q)`, `sqlite3_exec` with a built string; safe: `sqlite3_prepare_v2` + `sqlite3_bind_*`, `mysql_stmt_prepare`.
- **Pass criteria:** every SQL statement is constant (or assembled only from constant fragments) and all variable data — strings, numbers, LIKE patterns, INSERT/UPDATE values — is passed as bound parameters.
- **Verify before reporting:** the concatenated value is attacker-influenced (trace through services/DTOs; include second-order sources); its type at the concatenation point (`int`/`long`/`UUID` → not exploitable today → security bug, Low, per L08 v02); exclude test fixtures, migrations with constant data and builders that only use constants; a variable `sql` passed together with an argument list is safe if `sql` itself is constant.
- **Secure pattern:** prepared statements / parameterized queries everywhere, e.g. `jdbcTemplate.query("SELECT * FROM Product WHERE Description LIKE ?", new ProductRowMapper(), "%" + description + "%")`; wildcards go into the bound value; plus (defense in depth) least-privilege DB account and generic DB errors (→ INJ-16).
- **Insufficient fixes / anti-patterns:** manual escaping (`replace("'", "''")`, `addslashes`, `mysqli_real_escape_string` — useless in numeric contexts) instead of binding; input validation alone (O'Brian); checking that 0/1 rows are returned (L04 P1 s13 notes); hashing passwords (UNION tricks still bypass, s15 notes); WAF virtual patches (L01 s20-22; L11 s14 notes); DB-level encryption (decrypts on the fly, App s9); client-side validation.
- **Rating hints:** typically High-Critical: likelihood High (public, tool-supported: sqlmap), impact High (read all tables incl. password hashes and card data, modify data, bypass login, possibly OS commands — Heartland) → Critical. Medium when only reachable by authenticated admins or when a strictly least-privilege account limits it to non-sensitive tables. Typed, non-exploitable concatenation → Low (security bug).
- **Fix constraints (for remediation tasks):** preserve query semantics exactly — same WHERE logic, LIKE wildcard behavior (`%x%`), ordering, limits, NULL handling, transaction boundaries, column order for row mappers; keep parameter types (`setInt` vs `setString` can change comparison/collation). Regression tests: normal searches return the same rows; `O'Brian` works; `' OR ''='` and `x' UNION SELECT …--` return no extra rows and no error; for INSERT/UPDATE verify the persisted value in the DB.

### INJ-02 — ORM / query-builder raw query APIs

- **Classification:** Kingdom K1 · STRIDE T, I · CWE-89, CWE-564 (SQL Injection: Hibernate) · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — ORM raw APIs, grep-able SQLi
- **Course:** L08 v03 (`ProductRepositoryVulnerable.java`: `entityManager.createQuery("SELECT p FROM Product p WHERE p.description LIKE '%" + description + "%'")` → `no-match%' OR '%' = '` returns all products; `createNativeQuery(…)` + concatenation → UNION works; JPQL generally has no UNION but boolean injection still works; conclusion: "make sure to work with interfaces such as CrudRepository and use named parameters. Avoid using EntityManager and native queries, and never use string concatenation"; safe: `@Query("… LIKE CONCAT('%', :description, '%')")` + `@Param`, derived `findByDescriptionContaining`, `save(entity)`); L04 P3 s42 (SAST tools do not understand framework DB access).
- **Applies when:** an ORM, query builder or data mapper is used.
- **Look for:**
  - Escape-hatch APIs receiving a constructed string: JPA `createQuery`/`createNativeQuery`, Hibernate `createQuery`/`createSQLQuery`/`Restrictions.sqlRestriction`, Spring Data `@Query(nativeQuery = true)` with SpEL `#{…}` from input, jOOQ `DSL.field(String)`/`DSL.condition(String)`, MyBatis `${…}` (safe: `#{…}`).
  - Query-builder raw fragments: `whereRaw`, `orderByRaw`, `knex.raw`, `sequelize.query`, `Sequelize.literal`, TypeORM `.where("x = " + v)`, Prisma `$queryRawUnsafe`/`$executeRawUnsafe`.
  - ORM raw APIs with interpolation: Django `.raw(f"…")`, `.extra(where=[…])`, `RawSQL`; SQLAlchemy `text(f"…")`, `session.execute("…" + x)`; Rails `find_by_sql`, `where("… #{x}")`; Laravel `DB::raw`, `selectRaw`, `whereRaw`; EF Core `FromSqlRaw($"…{x}")`, `ExecuteSqlRaw`; GORM `db.Raw(fmt.Sprintf(…))`, `db.Where(fmt.Sprintf(…))`.
  - Filter objects built from user-chosen field names/operators (→ INJ-03, INJ-11).
- **Language hints:**
  - Java/Kotlin: `entityManager.createQuery("…" + x)`, `createNativeQuery`, `session.createQuery`, MyBatis `${param}`; safe: `setParameter("name", x)`, `@Param`, `CrudRepository`/`JpaRepository` derived queries, Criteria API with `cb.parameter`.
  - JS/TS (Node): `` sequelize.query(`…${x}`) ``, `knex.raw("…" + x)`, TypeORM `query("…" + x)`, Prisma `$queryRawUnsafe`; safe: Prisma `` $queryRaw`…${x}` `` (tagged template binds), `knex.raw('… ?', [x])`, Sequelize `replacements`/`bind`.
  - Python: Django `.raw()`, `.extra()`, `RawSQL`; SQLAlchemy `text("…" + x)`; safe: `text("… :x").bindparams(x=v)`, ORM filters `filter(Model.col == v)`.
  - PHP: Laravel `DB::select("… $x")`, `whereRaw`, `DB::raw`; Doctrine `createQuery("… $x")`; safe: `->where('col', $x)`, `setParameter`.
  - Go: GORM `db.Where("name = '" + x + "'")`, `db.Raw(fmt.Sprintf(…))`; safe: `db.Where("name = ?", x)`.
  - C#: EF Core `FromSqlRaw($"…{x}")`, `ExecuteSqlRaw`, Dapper with concatenated SQL; safe: `FromSqlInterpolated`/`FromSql` (parameterizes interpolations), Dapper anonymous parameter objects.
  - Ruby: `where("name = '#{x}'")`, `find_by_sql("…#{x}")`, `pluck(params[:col])`; safe: `where(name: x)`, `where("name = ?", x)`, `sanitize_sql_array`.
- **Pass criteria:** ORM usage stays on binding APIs (repository methods, named/positional parameters, criteria builders); raw APIs receive only constant SQL/JPQL/HQL with bound parameters.
- **Verify before reporting:** whether the API binds interpolations itself (Prisma `$queryRaw` tagged template, EF `FromSqlInterpolated` are safe; their `Unsafe`/`Raw` variants are not); the value source; JPQL/HQL limits (no UNION) reduce impact but OR/boolean injection still bypasses filters.
- **Secure pattern:** Spring Data repository interfaces with derived queries or `@Query` + named parameters (`CONCAT('%', :description, '%')`); `setParameter`; the query builder's binding API.
- **Insufficient fixes / anti-patterns:** "we use an ORM, so we are safe"; escaping inside JPQL; moving the concatenation into a SpEL expression.
- **Rating hints:** as INJ-01; native queries = raw SQL; JPQL/HQL boolean-only injection usually one impact level lower (no arbitrary-table UNION read, but filters bypassed and mapped entities exposed).
- **Fix constraints (for remediation tasks):** keep result types (entity vs projection vs `Object[]`), fetch joins, pagination, sorting and transaction/flush semantics; when replacing `createQuery` with a repository method keep the "empty search returns all" behavior if it existed. Regression tests as INJ-01.

### INJ-03 — Non-bindable SQL parts (identifiers, ORDER BY)

- **Classification:** Kingdom K1 · STRIDE T, I · CWE-89 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — ORDER BY/identifier residue, grep-able
- **Course:** largely [added]. L08 extract, generalized rule for prepared statements: identifiers (table/column names, ORDER BY) cannot be bound and need allowlisting (marked as an addition there); L04 P1 s44 (prepared statements primary; validation where binding is impossible); L04 P1 s52 (strict allowlisting when the primary defense is not available).
- **Applies when:** queries use user-chosen sort columns, sort directions, table/column names, column lists, LIMIT/OFFSET (some drivers) or variable-length IN lists.
- **Look for:**
  - `"ORDER BY " + sort`, `+ " " + dir`, `"SELECT " + columns + " FROM " + table`, `"LIMIT " + n`, `"IN (" + String.join(",", ids) + ")"`.
  - ORM sort/field parameters passed through unchecked: Rails `order(params[:sort])`, Django `order_by(request.GET['o'])`, Sequelize `order: [[req.query.col, req.query.dir]]`, Spring `JpaSort.unsafe(param)` [added], GORM `Order(param)`.
  - Attempts to bind identifiers (`ORDER BY ?` silently sorts by a constant) that later get "fixed" by concatenation.
- **Language hints:**
  - Java/Kotlin: `"ORDER BY " + sortField`, `JpaSort.unsafe(param)`, jOOQ `DSL.field(param)`; safe: `Map.of("name", "p.description", "price", "p.price").get(param)` + `Sort.Direction.fromString` with fallback.
  - JS/TS (Node): `` `ORDER BY ${req.query.sort} ${req.query.dir}` ``, `knex.orderByRaw`; safe: `knex.orderBy(ALLOWED[col] ?? 'id', dir === 'desc' ? 'desc' : 'asc')`.
  - Python: `f"ORDER BY {col}"`; safe: dict mapping; `psycopg.sql.Identifier(col)` only together with an allowlist.
  - PHP: `"ORDER BY {$_GET['sort']}"`; safe: `in_array($sort, $allowed, true)`.
  - Go: `fmt.Sprintf("ORDER BY %s", col)`; safe: `switch col { case "name": … }`.
  - C#: `$"ORDER BY {col}"`; safe: `switch` mapping to constant column names.
  - Ruby: `order("#{params[:sort]} #{params[:dir]}")`; safe: `order(ALLOWED.fetch(params[:sort], :created_at) => (params[:dir] == 'desc' ? :desc : :asc))`.
- **Pass criteria:** every identifier/keyword fragment derived from input is selected from a server-side allowlist (public name → fixed column expression); LIMIT/OFFSET bound or typed and range-checked; IN lists expanded to the matching number of placeholders with bound values.
- **Verify before reporting:** typed binding may already restrict the value (enum parameter, `int` limit); check whether and how the ORM quotes identifiers.
- **Secure pattern:** allowlist map (`{"price": "p.price", "name": "p.description"}`), direction as enum, `IN (?, ?, ?)` generated from the list size.
- **Insufficient fixes / anti-patterns:** quote escaping (identifiers are not string literals); loose regexes like `\w+` (still allow sorting by secret columns, which yields a boolean oracle) [added].
- **Rating hints:** often Medium-High: ORDER BY injection typically gives boolean/time-based blind extraction (Lab 3.3 technique) — slower but complete.
- **Fix constraints (for remediation tasks):** keep all public sort keys, the default order and tie-breakers; unknown keys fall back to the default instead of failing if clients send them today. Regression tests: every documented sort key works asc/desc; values like `name;--` or `(SELECT …)` yield the default order or 400.

### INJ-04 — Second-order SQLi and dynamic SQL in procedures

- **Classification:** Kingdom K1 · STRIDE T, I · CWE-89 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — second-order needs stored-data tracing
- **Course:** L04 P1 s11 (injected data may come "from a user or another system"); L04 P3 s44 (stored XSS fed by SQLi — payloads persist and are reused); L08 v02 (after the fix, the SQLi payload is stored literally — stored data remains attacker-controlled); L06 s29 (don't trust data from services/the DB). The term "second order" and stored-procedure specifics are [added] (not a named class in L04).
- **Applies when:** data read from the DB/cache/files is reused in dynamic SQL, or the database contains stored procedures, functions or triggers.
- **Look for:**
  - DB-loaded values (usernames, descriptions, saved filters, report definitions, config rows) concatenated into later queries (batch jobs, admin reports, `UPDATE … WHERE user='" + storedName + "'`).
  - Procedures with dynamic SQL: T-SQL `EXEC(@sql)` / `sp_executesql @sql` without a parameter list, PL/pgSQL `EXECUTE 'SELECT … ' || p`, MySQL `PREPARE stmt FROM CONCAT(…)`, Oracle `EXECUTE IMMEDIATE '…' || p`, `format('%s', p)` in PL/pgSQL.
  - Procedure calls built by concatenation (`"CALL p('" + x + "')"`, `"EXEC p '" + x + "'"`): the call itself is injectable even when the procedure is safe.
  - "Saved search"/report features storing SQL fragments.
- **Language hints:**
  - Java/Kotlin: `prepareCall("{call p('" + x + "')}")`; safe: `prepareCall("{call p(?)}")` + `setString`.
  - JS/TS (Node): `` query(`CALL p('${x}')`) ``; safe: `query('CALL p(?)', [x])`.
  - Python: `execute("EXEC p '" + x + "'")`; safe: `cursor.callproc('p', [x])`.
  - PHP: `$pdo->query("CALL p('$x')")`; safe: prepared `CALL p(?)`.
  - Go: `db.Exec("EXEC p '" + x + "'")`; safe: `db.Exec("EXEC p @x", sql.Named("x", v))`.
  - C#: `CommandText = "EXEC p '" + x + "'"`; safe: `CommandType.StoredProcedure` + `Parameters`.
  - Ruby: `connection.execute("CALL p('#{x}')")`; safe: `exec_query` with binds.
  - SQL files/migrations: `EXEC(`, `EXECUTE IMMEDIATE`, `sp_executesql` without params, `PREPARE … FROM CONCAT`; safe: `EXECUTE … USING`, `format('%I', …)`/`%L`, `QUOTENAME` + allowlist for identifiers.
- **Pass criteria:** data from storage is bound like request data; procedures use static SQL or parameterized dynamic SQL (`sp_executesql` with parameter list, `EXECUTE … USING`) and are invoked with bound parameters.
- **Verify before reporting:** show the write path that lets an attacker store the value (registration, profile, import) and the later read → concatenation path; review DB-side code in migrations and `*.sql` files.
- **Secure pattern:** bind parameters for every query regardless of data origin; in procedures `EXECUTE format('SELECT … WHERE c = $1') USING p` or `sp_executesql N'… @p', N'@p nvarchar(50)', @p`.
- **Insufficient fixes / anti-patterns:** "it was validated/escaped on input" (escaping is gone once stored); trusting admin-entered or imported data.
- **Rating hints:** likelihood Medium (two steps, hard for scanners); impact as INJ-01 and often higher because the second step runs in privileged batch/admin contexts.
- **Fix constraints (for remediation tasks):** don't change the stored data format; keep procedure signatures stable for other callers. Regression test: store a value containing `'` and `--`, trigger the second step, verify correct behavior and no SQL error.

### INJ-05 — OS command injection

- **Classification:** Kingdom K1 · STRIDE T, I, E · CWE-78, CWE-77, CWE-88 (argument injection [added]) · OWASP A05:2025 Injection (A03:2021) · typically a *bug*; *flaw* if the design requires shelling out with user data
- **Tier:** P1 — command injection, #1 KEV weakness
- **Course:** L03 s3-4 (Exercise 1: `Runtime.exec({"/bin/sh", "-c", "ls " + directory})` → `"/etc; cat /etc/passwd"`; fix as taught: "perform proper input validation"); L04 P1 s45-52 (`"/bin/sh", "-c", "cat " + filename`; WebGoat's partial transformation still injectable, s49 notes; probes `"`, `; ifconfig`, `& ipconfig`; quoted path broken out with `"; ifconfig"`; app ran as root → "remote root shell"; fix s52: (1) don't invoke the OS — use I/O classes such as `FileReader`/`FileInputStream`, (2) strict allowlisting: letters, maybe digits, one dot, ≤25 chars, (3) minimal privileges); Lab 2 attack 8 (`"du -h " + FILES_DIR + options` via `/bin/sh -c`; `USAGE *; nmap localhost`; fix `validateCommand` = `^USAGE [*.]$`); Lab 4.1 (Pinger `ping -c 1 <input>`; `;`, `&&`, `|` work); Lab 8 Ch2 (reverse shell via `child_process.exec`; fix: `execFile` with argument array and no shell); Exam Q2c (`cmd[2] = "ping -c 1 " + args[0]` → `java Ping "localhost; id"`; fix: argument array without `/bin/sh -c` + validate the host); Exam Q2d (non-setuid `java` still runs injected commands as the invoking user — still a vulnerability); L01 s15 (Heartland: SQLi → OS commands).
- **Applies when:** the code starts processes or calls shell/OS command APIs.
- **Look for:**
  - Shell wrappers with any concatenated/interpolated part: `"/bin/sh", "-c"`, `bash -c`, `cmd.exe /c`, `powershell -Command`.
  - String-based exec APIs that invoke a shell: C `system()`/`popen()`, PHP `system`/`exec`/`shell_exec`/`passthru`/`popen`/`proc_open(string)`/backticks, Python `os.system`/`os.popen`/`subprocess.*(…, shell=True)`, Node `child_process.exec`/`execSync`/`spawn(…, {shell: true})`, Ruby backticks/`%x()`/`system(string)`/`IO.popen(string)`/`open("|…")`, Go `exec.Command("sh", "-c", …)`, .NET `Process.Start("cmd.exe", "/c " + x)`.
  - File/network operations implemented via shell commands (`cat`, `ls`, `du`, `ping`, `convert`, `zip`, `curl`) instead of native APIs.
  - Argument injection without a shell: user values that can start with `-` (`git`, `tar`, `curl -o`, `find -exec`, `ssh -o…`), missing `--` separator [added].
  - Input-influenced environment, working directory or `PATH`; processes running as root (Dockerfile without `USER`, `sudo java …`).
- **Language hints:**
  - Java/Kotlin: `Runtime.getRuntime().exec(`, `new ProcessBuilder("sh", "-c", …)`; safe: `new ProcessBuilder("ping", "-c", "1", host)` after an allowlist check; native `Files.list`, `Files.size`, `InetAddress.isReachable`.
  - JS/TS (Node): `child_process.exec(`, `execSync(`, `spawn(cmd, {shell: true})`, `shelljs.exec`; safe: `execFile('ping', ['-c', '1', host])`, `spawn('du', ['-h', dir])`.
  - Python: `os.system(`, `os.popen(`, `subprocess.run(cmd, shell=True)`; safe: `subprocess.run(['ping', '-c', '1', host], check=True)`; `shlex.quote` only as a last resort.
  - PHP: `system(`, `exec(`, `shell_exec(`, `passthru(`, `popen(`, backticks; safe: `proc_open([...])` with an array (PHP ≥ 7.4); `escapeshellarg` as a last resort, never `escapeshellcmd` alone.
  - Go: `exec.Command("sh", "-c", s)`; safe: `exec.Command("ping", "-c", "1", host)`.
  - C#: `Process.Start("cmd.exe", "/c " + x)`, `ProcessStartInfo { FileName = "/bin/sh", Arguments = "-c " + x }`; safe: `ProcessStartInfo.ArgumentList.Add(x)` with a fixed executable.
  - Ruby: `` `…#{x}` ``, `%x(…)`, `system("cmd #{x}")`, `IO.popen(str)`, `Open3.capture2(str)`; safe: `system("ping", "-c", "1", host)`, `Open3.capture2("du", "-h", dir)`.
  - C: `system(`, `popen(`, `execl("/bin/sh", "sh", "-c", buf, …)`; safe: `execve`/`posix_spawn` with an argv array.
- **Pass criteria:** no untrusted data reaches a shell; preferably no OS command at all (native API); if a process is required it is started without a shell, with a fixed executable and an argument array; user-controlled arguments are allowlist-validated and cannot act as options (`--` or prefix); the process runs with least privilege.
- **Verify before reporting:** the concatenated value is attacker-influenced (incl. file names, headers, DB values); a strict anchored allowlist (VAL-02/VAL-08) really excludes `;`, `|`, `&`, `$`, `` ` ``, `(`, `)`, `<`, `>`, newline, quotes and a leading `-`; argument-array APIs without a shell are not shell-injectable (report argument injection separately if relevant).
- **Secure pattern (ranked as taught):** (1) native API instead of an OS command (`Files.list(path)` instead of `ls`, `FileInputStream` instead of `cat`); (2) strict allowlist (`^USAGE [*.]$`; file name letters/digits/one dot/≤25 chars; IP address format); (3) least-privilege process, never root; [added] argument arrays without a shell in every case.
- **Insufficient fixes / anti-patterns:** blocking `;` only (`|`, `&&`, `$( )`, newline remain); quoting the argument inside the command string (`"; ifconfig"` breaks out, L04 P1 s50); partial transformations (s49 notes); `escapeshellcmd`; keyword denylists (`require`, `exec`, `rm` — Lab 8 Ch2); hiding output (out-of-band reverse shells still work, Lab 8 Ch2); relying on the interpreter's file permissions (Exam Q2d).
- **Rating hints:** Critical when reachable without authentication and the process is privileged (root → full compromise, L04 P1 s51); High otherwise (arbitrary commands with the service account, pivot into the internal network); authenticated admin-only diagnostics: Medium-High.
- **Fix constraints (for remediation tasks):** keep the exact output the caller parses (e.g. `du -h` human-readable sizes, ping statistics), exit-code handling and timeouts; when switching to a native API replicate behavior (hidden files, sorting, symlinks). Regression test: legitimate inputs (`*`, `.`, valid IP/host) give identical output; `x; id`, `x && id`, `$(id)`, `` `id` ``, `-oProxyCommand=…` are rejected or treated as literal data.

### INJ-06 — Code injection (eval, dynamic dispatch)

- **Classification:** Kingdom K1 (7PK "Unsafe Reflection" [added]) · STRIDE T, I, E · CWE-94, CWE-95, CWE-470 (Unsafe Reflection), CWE-621 (Variable Extraction Error) · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — eval/code injection, CWE #10
- **Course:** Lab 8 Ch2 (Node.js PDF export: path parameters `from`/`range` of `GET /api/order/from/<FROM>/range/<QUANTITY>` inserted unvalidated into evaluated server-side JS → `1;require('child_process').exec(…)` → reverse shell as root; asynchronous job gave no in-band signal; developer fix: never evaluate request data as code, validate `from` as a date and `quantity` as a positive integer; infrastructure fix: non-root, egress filtering; insufficient: blacklisting `require`/`exec`, escaping quotes); L04 P2 s45-47 (`eval()` "takes a string and executes it as JavaScript code"; "be extra careful when using unescape() or eval()" — the browser variant belongs to XSS); Lab 5.6 (deprecated single-argument `parse_str($query)` creates arbitrary PHP variables from the query string).
- **Applies when:** the language/runtime can evaluate strings or dispatch by name at runtime (JS, Python, PHP, Ruby, Groovy, Java scripting/reflection, C# scripting).
- **Look for:**
  - Eval-family sinks with non-constant input: JS `eval`, `new Function(`, `setTimeout/setInterval(string)`, Node `vm.runIn*Context` (not a security sandbox [added]); Python `eval`/`exec`/`compile`; PHP `eval`, `assert(string)` (PHP < 8), `create_function`, `preg_replace` with `/e`; Ruby `eval`/`instance_eval`/`class_eval`; Groovy `GroovyShell.evaluate`; Java `ScriptEngine.eval`; C# `CSharpScript.EvaluateAsync`.
  - Dispatch by user-controlled names: Java `Class.forName(param)`, `getMethod(param).invoke`; JS `obj[req.query.fn]()`; Python `getattr(obj, request.args['m'])()`, `__import__(name)`, `importlib.import_module(param)`; Ruby `send(params[:m])`, `constantize`; PHP `$func()`, `call_user_func($_GET['f'])`, `new $class`.
  - Dynamic module loading from input: `require(userPath)`, `import(userPath)`, PHP `include($_GET['page'])` (also file inclusion → FILE).
  - Variable injection: PHP `extract($_GET/$_POST)`, single-argument `parse_str($str)`, variable variables `$$name`.
  - JNDI lookups with user-influenced names (`InitialContext.lookup(x)`, `JndiTemplate.lookup(x)`): `ldap://`/`rmi://` URLs load remote objects (ASVS 5.0 1.3.8) [added].
- **Language hints:**
  - Java/Kotlin: `ScriptEngineManager().getEngineByName(…).eval(`, `GroovyShell`, `Class.forName(`, `Method.invoke`, runtime compilers (`javax.tools.JavaCompiler`, Janino), `InitialContext.lookup(` with non-constant names [added].
  - JS/TS (Node): `eval(`, `Function(`, `vm.run*`, `setTimeout("…" + x)`, `require(x)`, sandbox libs such as `vm2`/`safe-eval` (escapable) [added].
  - Python: `eval(`, `exec(`, `compile(`, `getattr(`, `__import__(`, `importlib.import_module(`; safe for literals only: `ast.literal_eval`.
  - PHP: `eval(`, `assert(`, `create_function(`, `preg_replace('/…/e'`, `call_user_func(`, `$$`, `extract(`, `parse_str($x)` (one argument).
  - Go: no eval; watch embedded interpreters (`goja`, `otto`, `yaegi`) and `plugin.Open(userPath)`.
  - C#: `CSharpScript.EvaluateAsync(`, `Type.GetType(param)` + `Activator.CreateInstance`, `MethodInfo.Invoke`, `DataTable.Compute(expr)` [added].
  - Ruby: `eval(`, `instance_eval(`, `class_eval(`, `send(params…)`, `public_send`, `constantize`, `Object.const_get(param)`.
- **Pass criteria:** untrusted data is never evaluated as code; dynamic dispatch/import uses a fixed allowlist map from public names to functions/classes; request data is never extracted into program variables; JNDI names are constants or come from an allowlist [added].
- **Verify before reporting:** the evaluated string contains attacker-influenced data (incl. stored data); `JSON.parse` and `ast.literal_eval` are not code evaluation; reflection on constant names is fine.
- **Secure pattern:** replace eval with parsing (`JSON.parse`, `Number()`, a date parser, a restricted expression parser); allowlist maps (`{"pdf": exportPdf, "csv": exportCsv}`); typed validation of the inputs (date, positive integer — Lab 8 Ch2); two-argument `parse_str($q, $arr)`.
- **Insufficient fixes / anti-patterns:** keyword blacklists (`require`, `exec`, `process`); escaping quotes; "sandboxes" such as Node `vm`/`vm2` or Python restricted globals [added]; relying on asynchronous execution hiding output.
- **Rating hints:** Critical (remote code execution) when reachable by any (even authenticated) user; High when admin-only; running as root and missing egress filtering increase impact (Lab 8 Ch2).
- **Fix constraints (for remediation tasks):** re-implement the evaluated logic in code with identical results (e.g. date-range computation); keep accepted input formats. Regression test: valid ranges/dates produce the same output; `1;require('child_process')`- or `__import__('os')`-style inputs are rejected with 400 and nothing executes.

### INJ-07 — Insecure deserialization [added]

- **Classification:** Kingdom K1 (not in the course's kingdom examples) · STRIDE T, E, D · CWE-502 · OWASP A08:2025 Software or Data Integrity Failures (A08:2021) · typically a *bug*; *flaw* if the protocol is designed around native serialization of client data
- **Tier:** P1 — deserialization sinks grep-able, CWE #15
- **Course:** [added] — deserialization vulnerabilities are not taught (L07 scope note; L04 list of uncovered classes). Closest course material: L07 examples store keys with `ObjectOutputStream.writeObject`/`ObjectInputStream.readObject()` without comment (the extract flags `readObject()` on untrusted files as a review risk); L06 s29 (don't trust input and services); L10 s27 (data read back from storage crosses a trust boundary).
- **Applies when:** the code deserializes bytes/strings an attacker can supply or modify (requests, cookies, hidden fields, caches, queues, uploaded files, shared session stores).
- **Look for:**
  - Native or polymorphic deserializers on untrusted input (see hints), especially with type information taken from the data.
  - Serialized blobs in cookies, hidden fields, parameters, ViewState; magic prefixes: `rO0AB`/`aced0005` (Java), `gASV`/`\x80\x04` (pickle), `O:<n>:` (PHP), `AAEAAAD` (.NET BinaryFormatter), `BAh` (Ruby Marshal) [added].
  - Signature/MAC checked after deserialization, or HMAC keys hard-coded; "encrypted" blobs without integrity.
  - YAML/XML loaders that instantiate arbitrary types.
- **Language hints:**
  - Java/Kotlin: `ObjectInputStream.readObject`, `XMLDecoder`, XStream `fromXML`, Kryo/Hessian without class registration, Jackson `enableDefaultTyping`/`activateDefaultTyping`/`@JsonTypeInfo(use = Id.CLASS)`, SnakeYAML `new Yaml().load` (< 2.0 or without `SafeConstructor`); safe: `ObjectInputFilter` allowlist, plain DTO JSON.
  - JS/TS (Node): `node-serialize.unserialize`, `funcster`, `serialize-javascript` output passed to `eval`, `js-yaml.load` with unsafe schema (old versions) [added]; safe: `JSON.parse` into validated DTOs.
  - Python: `pickle.loads`, `cPickle`, `shelve`, `dill`, `jsonpickle.decode`, `yaml.load` without `SafeLoader` / `yaml.unsafe_load`, `numpy.load(allow_pickle=True)`, `torch.load` without `weights_only=True`; safe: `json`, `yaml.safe_load`.
  - PHP: `unserialize($_COOKIE[…])`/request data, `phar://` wrappers on user-controlled paths; safe: `json_decode`, `unserialize($x, ['allowed_classes' => false])`.
  - Go: `encoding/gob` from untrusted peers (DoS) [added]; generally safe JSON; watch YAML into `interface{}` used for logic.
  - C#: `BinaryFormatter`, `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, `ObjectStateFormatter`, Json.NET `TypeNameHandling` ≠ `None`, `JavaScriptSerializer` with `SimpleTypeResolver`; safe: `System.Text.Json` into concrete types.
  - Ruby: `Marshal.load`, `YAML.load` (Psych < 4) / `YAML.unsafe_load`, `Oj.load` in object mode; safe: `JSON.parse`, `YAML.safe_load`.
- **Pass criteria:** untrusted data is parsed only with data-only formats into fixed types (JSON → DTO, no type info from the data), or native deserialization is restricted to an explicit class allowlist and the data is integrity-protected and verified **before** deserialization.
- **Verify before reporting:** the byte source is attacker-reachable (not only files the app writes itself); library version and configuration (SnakeYAML 2.x and Psych 4 are safe by default; PyYAML `load` requires an explicit Loader); gadget availability affects exploitability, not the existence of the finding.
- **Secure pattern:** JSON/protobuf into explicit DTOs; Java `ObjectInputFilter`/`jdk.serialFilter` allowlist; Jackson without default typing (or a `PolymorphicTypeValidator` allowlist); `yaml.safe_load`; server-side state instead of client-side blobs, or sign-then-verify.
- **Insufficient fixes / anti-patterns:** denylisting known gadget classes; Base64/encryption without integrity; validating the object after `readObject` (code already ran).
- **Rating hints:** Critical when reachable pre-authentication with a gadget-bearing classpath (RCE); High otherwise; Medium for DoS-only cases (deep nesting, huge collections).
- **Fix constraints (for remediation tasks):** keep wire compatibility with existing clients and persisted blobs (migrate stored data; read the old format through a filtered allowlist during transition). Regression test: legitimate objects round-trip; an object of a non-allowlisted class is rejected before instantiation.

### INJ-08 — XML external entities (XXE) and parser config

- **Classification:** Kingdom K1 (7PK "XML Validation" [added]) · STRIDE I, D, E (via SSRF) · CWE-611, CWE-776 (entity expansion) · OWASP A02:2025 Security Misconfiguration (A05:2021; A04:2017 XXE) · typically a configuration *bug*
- **Tier:** P1 — XXE parser config; ASVS 1.5.1 L1
- **Course:** L04 P1 s55-59 (external entities fetch local or remote content via a URL; `<!ENTITY attack SYSTEM "file://localhost/etc/passwd">` stored and reflected; backends may accept XML "even if the client-side only sends JSON data", s56 notes; fix s59: "configure the XML parser correctly" — not supporting external entities "effectively prevents XML External Entity injection attacks"; "if possible, don't use XML but use less complex data formats such as JSON"); Lab 3.4 (Bulk Order XML upload, `file:///etc/shadow`); Lab 3.5 (same XXE → SSRF to `http://127.0.0.1:8888/debug`, leaking the MySQL password and the JWT key; input validation alone is weaker than parser configuration).
- **Applies when:** the application parses XML from untrusted sources (request bodies, uploads incl. DOCX/XLSX/SVG, SAML, SOAP, RSS, XSLT, configuration supplied by users).
- **Look for:**
  - Java parser factories without hardening: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `XMLReader`, dom4j `SAXReader`, JDOM `SAXBuilder`, JAXB `Unmarshaller` on a raw stream; Spring endpoints `consumes = "application/xml"`.
  - .NET `XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }` with an `XmlResolver`, `XmlTextReader`/`XmlDocument` on old frameworks.
  - PHP `LIBXML_NOENT`, `LIBXML_DTDLOAD`, `libxml_disable_entity_loader(false)` (PHP < 8).
  - Python `lxml.etree.XMLParser(resolve_entities=True)` or lxml default parser on untrusted input, `xml.sax`/`pulldom` with external general entities enabled; safe: `defusedxml`.
  - Ruby Nokogiri `noent`/`dtdload` options; Node `libxmljs.parseXml(x, { noent: true })`; C libxml2 `XML_PARSE_NOENT | XML_PARSE_DTDLOAD`.
- **Language hints:**
  - Java/Kotlin: `DocumentBuilderFactory.newInstance()` without `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`; `XMLInputFactory` without `SUPPORT_DTD=false` and `IS_SUPPORTING_EXTERNAL_ENTITIES=false`; `TransformerFactory` without `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_STYLESHEET` = `""`.
  - JS/TS (Node): `libxmljs` with `noent: true`; `xml2js`/`fast-xml-parser` do not resolve external entities (safe) [added].
  - Python: `lxml.etree.fromstring(data)` with default parser on untrusted input (version-dependent), `XMLParser(resolve_entities=True, load_dtd=True, no_network=False)`; safe: `defusedxml.ElementTree.fromstring`.
  - PHP: `simplexml_load_string($x, 'SimpleXMLElement', LIBXML_NOENT)`, `DOMDocument::loadXML($x, LIBXML_NOENT | LIBXML_DTDLOAD)`.
  - Go: `encoding/xml` does not process external entities (safe); libxml2 bindings with `NOENT` are not.
  - C#: `XmlReaderSettings.DtdProcessing = DtdProcessing.Parse` + `XmlUrlResolver`; safe: `DtdProcessing.Prohibit`, `XmlResolver = null`.
  - Ruby: `Nokogiri::XML(x) { |c| c.noent.dtdload }`; REXML without entity-expansion limits.
  - C: `xmlReadMemory(…, XML_PARSE_NOENT | XML_PARSE_DTDLOAD)`.
- **Pass criteria:** every parser that sees untrusted XML disallows DOCTYPE declarations (or at least external general/parameter entities and external DTD loading) and limits entity expansion; endpoints that do not need XML do not accept it.
- **Verify before reporting:** platform defaults (Java JAXP is not safe by default; .NET ≥ 4.5.2 `XmlDocument`, Go `encoding/xml` and libxml2 ≥ 2.9 without `NOENT` are safe); untrusted XML actually reaches that parser; reflection of parsed content increases impact, but blind/out-of-band XXE is still exploitable.
- **Secure pattern:** Java: `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); dbf.setFeature("http://xml.org/sax/features/external-general-entities", false); dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false); dbf.setXIncludeAware(false); dbf.setExpandEntityReferences(false);` — Python `defusedxml`; or switch to JSON (course).
- **Insufficient fixes / anti-patterns:** validating XML content after parsing (entities already resolved); input validation alone (Lab 3.4); blocking only `file://` (`http://` → SSRF, other schemes); relying on the client sending only JSON (L04 P1 s56 notes).
- **Rating hints:** High (arbitrary file read with the application's rights — `/etc/shadow` if root; configuration secrets; SSRF to internal endpoints, Lab 3.5); Critical when leaked keys/passwords enable full takeover; Medium for entity-expansion DoS only.
- **Fix constraints (for remediation tasks):** if DTDs are legitimately required, resolve them from a local catalog instead of file/network; keep namespace awareness and schema validation behavior. Regression test: a valid sample document parses identically; a document with `<!DOCTYPE …><!ENTITY x SYSTEM "file:///etc/hostname">` is rejected or the entity is not expanded.

### INJ-09 — Expression-language injection (SpEL/OGNL) [added]

- **Classification:** Kingdom K1 · STRIDE T, E · CWE-917 (Expression Language Injection), CWE-94 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — EL injection rarer, Java-specific
- **Course:** [added] — not covered in the slides. Related course lesson: never evaluate request data as code (Lab 8 Ch2); the course framework (Spring/Thymeleaf, L08) evaluates SpEL internally, so user-controlled expression strings are a realistic sink in course-style apps.
- **Applies when:** an expression-language engine evaluates strings at runtime: Spring SpEL, Struts 2/OGNL, Jakarta EL, MVEL, JEXL, Spring Data `@Query` SpEL, rule engines, formula features.
- **Look for:**
  - `new SpelExpressionParser().parseExpression(userInput).getValue(…)`, especially with `StandardEvaluationContext` (full type access).
  - OGNL `Ognl.getValue(expr, …)`, Struts 2 `%{…}` evaluation of parameters, `ValueStack.findValue(userInput)`.
  - Jakarta EL `ELProcessor.eval`, `ExpressionFactory.createValueExpression(ctx, userInput, …)`; Bean Validation `buildConstraintViolationWithTemplate(userValue)` (message templates are EL-interpolated in Hibernate Validator) [added].
  - MVEL `MVEL.eval`, JEXL `createExpression(userInput)`; .NET `System.Linq.Dynamic.Core` `DynamicExpressionParser.ParseLambda(userInput)`; Node `mathjs.evaluate`/`expr-eval` exposing unsafe functions [added].
- **Language hints:**
  - Java/Kotlin: `SpelExpressionParser`, `StandardEvaluationContext`, `Ognl.getValue`, `ELProcessor`, `ExpressionFactory`, `MVEL.eval`, `JexlEngine.createExpression`; safe: constant expressions with `SimpleEvaluationContext.forReadOnlyDataBinding()` and user data as variables.
  - JS/TS (Node): `mathjs.evaluate(userInput)` without restricting `import`/`createUnit`, `expr-eval` with member access [added].
  - Python: `simpleeval` misconfiguration, `pandas.eval`/`DataFrame.query(userInput)` [added].
  - PHP: Symfony `ExpressionLanguage->evaluate($userInput, …)` with providers exposing functions.
  - Go: `govaluate`/`expr` with functions exposing side effects [added].
  - C#: `DynamicExpressionParser.ParseLambda(…, userInput)`, `DataTable.Compute`.
  - Ruby: Liquid is safe by design; custom DSLs built on `instance_eval` (→ INJ-06).
- **Pass criteria:** user input is never parsed as an expression; if users must supply formulas/filters, a restricted evaluator without type/method/reflection access is used and user data is bound as variables.
- **Verify before reporting:** the expression string itself (not just a variable bound into it) contains user data; `SimpleEvaluationContext` and `#variable` binding are safe.
- **Secure pattern:** constant expression with variables: `parser.parseExpression("#name == 'x'")` + `ctx.setVariable("name", input)`; `SimpleEvaluationContext`; Bean Validation messages with parameters instead of raw user values.
- **Insufficient fixes / anti-patterns:** denylisting `T(`, `Runtime`, `getClass`; regex filters over expressions.
- **Rating hints:** Critical/High — EL injection usually yields RCE (an expression such as `T(java.lang.Runtime)` reaching the evaluator is the typical indicator).
- **Fix constraints (for remediation tasks):** keep supported user features (formulas, filters) by moving them to a restricted evaluator with the same operators. Regression test: legitimate expressions evaluate identically; type references (`T(…)`) are rejected.

### INJ-10 — Server-side template injection [added]

- **Classification:** Kingdom K1 · STRIDE T, I, E · CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine), CWE-94 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — SSTI; ASVS 1.3.7 L2
- **Course:** [added] — not covered. Related: L08 (Thymeleaf templates as view technology; `th:utext` vs `th:text` is output encoding → XSS module); L04 P3 s42 (SAST tools lack understanding of the view technology → review templates manually).
- **Applies when:** a template engine renders templates and some part of the template **source** or the template **name** is influenced by users (user-editable mail/CMS/notification templates, template names from input, string concatenation into template source).
- **Look for:**
  - Strings built from input rendered as templates: Jinja2 `render_template_string(user)`/`Environment().from_string(user)`, Django `Template(user)`, Mako `Template(user)`, Twig `createTemplate($user)`, Blade `Blade::render($user)`, Smarty `fetch('string:' . $x)`, Freemarker `new Template(name, new StringReader(user), cfg)`, Velocity `Velocity.evaluate(ctx, w, tag, user)`, Pebble/Handlebars/Mustache `compile(user)`, Go `template.New("").Parse(user)`, ERB `ERB.new(user).result`, Node `ejs.render(user)`, `pug.render(user)`, `nunjucks.renderString(user)`, lodash `_.template(user)`, Razor engines compiling user strings.
  - Thymeleaf view names or fragment selectors built from input (`return "pages/" + lang;`) and `__${…}__` preprocessing of user data [added].
  - Template names/paths from requests (`render(request.args['tpl'])`) — also file inclusion (FILE).
  - Template contexts exposing dangerous objects (Freemarker `?new`/`Execute`, application beans, `request`/`os` objects) [added].
  - Python format-string injection: a user-supplied format string passed to `str.format(obj=…)`/`format_map` allows attribute and index traversal (`{obj.__init__.__globals__[SECRET]}`) and leaks secrets (ASVS 5.0 1.3.10) [added].
- **Language hints:**
  - Java/Kotlin: Freemarker `new Template(…, new StringReader(x), …)`, Velocity `evaluate`, Thymeleaf `return "…" + userInput` from controllers, Pebble `getLiteralTemplate(x)`.
  - JS/TS (Node): `ejs.render(x)`, `pug.render(x)`/`pug.compile(x)`, `nunjucks.renderString(x)`, `Handlebars.compile(x)`, `_.template(x)`.
  - Python: `render_template_string(`, `Environment().from_string(`, `jinja2.Template(`, `django.template.Template(`, `mako.template.Template(`; `user_fmt.format(obj)`/`.format_map(` (safe: `string.Template.safe_substitute` with plain values) [added].
  - PHP: Twig `createTemplate(`, Smarty `string:` resources, `Blade::render(`.
  - Go: `text/template`/`html/template` `Parse(userInput)` (with FuncMaps exposing system functions).
  - C#: RazorEngine/RazorLight `CompileRenderStringAsync(key, userTemplate, …)`.
  - Ruby: `ERB.new(x).result(binding)`, `Haml::Engine.new(x)`, `Slim::Template.new { x }`; Liquid is the safe choice for user templates.
- **Pass criteria:** templates are static files or constant strings; user input enters only as data in the render context; view/template names come from an allowlist; user-editable templates use a logic-less or sandboxed engine without access to code.
- **Verify before reporting:** distinguish data passed into `render(template, data)` (no SSTI; XSS is checked elsewhere) from data concatenated into the template source; an input like `{{7*7}}` or `${7*7}` rendering as `49` is the indicator to cite.
- **Secure pattern:** `render_template("page.html", name=user)`; constant view names or a key → view map; Jinja2 `SandboxedEnvironment` / Liquid / Mustache (logic-less) for user-editable templates.
- **Insufficient fixes / anti-patterns:** escaping `{{` only; denylisting `__class__`, `import`, `getClass`.
- **Rating hints:** Critical/High (RCE in most engines); Medium for logic-less engines with only data exposure.
- **Fix constraints (for remediation tasks):** keep the rendered output of existing templates (placeholders, filters); migrate user-editable templates to placeholders supported by the safe engine. Regression test: content `{{7*7}}` renders literally (or is rejected).

### INJ-11 — NoSQL injection [added]

- **Classification:** Kingdom K1 · STRIDE T, I, S · CWE-943 (Improper Neutralization of Special Elements in Data Query Logic) · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — NoSQL operator injection common; 1.2.4 L1
- **Course:** [added] — NoSQL is not covered. Course basis: injection into any interpreter (L04 P1 s11); attacker-controlled structure changing semantics (JSON duplicate-key injection, L04 P1 s54); login bypass by changing query logic (Lab 3.1).
- **Applies when:** MongoDB, CouchDB, Elasticsearch, Redis, DynamoDB, Firestore, Cassandra (CQL), Neo4j (Cypher) or similar stores are queried with input.
- **Look for:**
  - Query objects built directly from request data so that operators can be injected: `User.findOne({ user: req.body.user, pass: req.body.pass })` where the value can be an object such as `{"$ne": null}`; extended query-string parsing (`?pass[$ne]=x`).
  - String-built queries/scripts: Mongo `$where: "this.name == '" + x + "'"`, `$function`/`$accumulator`/`mapReduce` with user JS; Cypher `"MATCH (u {name:'" + x + "'})"`; CQL concatenation; Elasticsearch `query_string` with raw user syntax or script queries with user scripts; Redis `EVAL` scripts built from input.
  - Field names or operators taken from input (`{[req.query.field]: value}`); `$regex` with user patterns (ReDoS, → VAL-08).
- **Language hints:**
  - JS/TS (Node): `Model.find(req.body)`, `findOne({ email: req.body.email })` without type check, `$where`, Mongoose `sanitizeFilter` off; safe: `String(req.body.email)`, zod string schemas, `mongoose.set('sanitizeFilter', true)`, `express-mongo-sanitize`.
  - Python: `db.users.find({"user": request.json["user"]})` where the value may be a dict; `$where` strings; safe: `isinstance(v, str)` checks, pydantic `str` fields.
  - Java/Kotlin: `new BasicDBObject("$where", "…" + x)`, `Document.parse("{name:'" + x + "'}")`, `new BasicQuery(json + x)`; safe: `Filters.eq("name", x)`, Spring Data Mongo `@Query("{ 'name': ?0 }")`, Neo4j parameter maps.
  - PHP: `$collection->find(['user' => $_POST['user']])` with `user[$ne]=`; safe: `(string)$_POST['user']` after validation.
  - Go: `bson.M{"user": input}` with `input` of type `interface{}` from JSON; safe: typed struct fields.
  - C#: `BsonDocument.Parse("{name:'" + x + "'}")`, `new JsonFilterDefinition<T>(json + x)`; safe: `Builders<T>.Filter.Eq(u => u.Name, x)`.
  - Ruby: Mongoid `User.where(params[:filter])`, `$where`; safe: permitted scalar params (`params.require(:u).permit(:name)`) with type checks.
- **Pass criteria:** query values are type-checked scalars before they enter query objects; no user-influenced server-side JavaScript or script queries; Cypher/CQL/search DSL strings use parameters; field names and operators come from allowlists.
- **Verify before reporting:** whether the body/query parser can produce objects (JSON bodies always can; urlencoded only with extended parsing); whether a schema enforces string types on query filters (Mongoose casts documents, filter casting depends on `strictQuery`/`sanitizeFilter`).
- **Secure pattern:** schema validation with type coercion to string/number; driver filter builders; parameterized Cypher (`$name`); MongoDB `security.javascriptEnabled: false`.
- **Insufficient fixes / anti-patterns:** escaping quotes (operator injection needs none); stripping `$` from strings only (objects still pass).
- **Rating hints:** High for authentication bypass or data dump; Critical when server-side JavaScript execution is enabled.
- **Fix constraints (for remediation tasks):** keep intended query features (ranges, filters) by building them server-side from validated scalars. Regression test: a login request with an object-typed password is rejected (400) and does not authenticate.

### INJ-12 — JSON/XML injection via string building

- **Classification:** Kingdom K1 · STRIDE T, E · CWE-91 (XML Injection), CWE-116, CWE-74 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — needs consumer parsing semantics
- **Course:** L04 P1 s53-54 (frontend builds JSON by concatenation `"{ \"account\":\"user\",\"username\":\"" + username + "\",\"password\":\"" + password + "\" }"`; `password=Un6-rT1R","account":"admin` → duplicate key, the parser keeps the last → admin; XML user-store variant appends `<admin>1</admin>` and an extra user); L04 P1 s59 (fix: input validation before inserting, strict whitelisting of allowed characters + maximum length); L03 s9 (XML injection named).
- **Applies when:** code produces JSON, XML, YAML, CSV, properties/INI or other structured documents (incl. inter-service messages, SOAP bodies, config files) from data.
- **Look for:**
  - Concatenation/templating of structured documents: `"{\"" + …`, `'{"role":"' + x + '"}'`, `"<user><name>" + name + "</name>"`, `StringBuilder.append("<…>")`, f-strings producing JSON, PHP heredoc XML, `String.format("{\"id\":%s}", x)`.
  - Security-relevant fields (role, account type, admin flag, price, owner) placed in the same document as user-controlled fields.
  - Consumers that accept duplicate keys (most JSON parsers keep the last) or lenient syntax [added].
  - YAML/INI/properties/CSV written from user input containing newlines (configuration injection, 7PK "Setting Manipulation") [added].
- **Language hints:**
  - Java/Kotlin: `"{\"…\":\"" + x`, `String.format` producing JSON/XML; safe: Jackson `writeValueAsString(dto)`, `JsonGenerator`, StAX `XMLStreamWriter.writeCharacters(x)`, JAXB.
  - JS/TS (Node): `` `{"role":"${x}"}` `` followed by `JSON.parse`; safe: `JSON.stringify(obj)`, `xmlbuilder2`.
  - Python: `f'{{"role": "{x}"}}'`, `"<a>" + x + "</a>"`; safe: `json.dumps`, `ElementTree.SubElement(...).text = x`.
  - PHP: `'{"role":"' . $x . '"}'`, `"<user>$x</user>"`; safe: `json_encode`, `DOMDocument::createTextNode`.
  - Go: `` fmt.Sprintf(`{"role":"%s"}`, x) ``; safe: `json.Marshal`, `xml.Marshal`.
  - C#: `$"{{\"role\":\"{x}\"}}"`; safe: `JsonSerializer.Serialize`, `XElement`, `XmlWriter.WriteString`.
  - Ruby: `"{\"role\":\"#{x}\"}"`; safe: `to_json`, `Nokogiri::XML::Builder`.
- **Pass criteria:** structured documents are produced with serializers/DOM APIs that encode data; server-controlled fields cannot be overridden by user fields; security-relevant parsers reject duplicate keys.
- **Verify before reporting:** the built document is parsed later by a component that trusts its structure (backend service, user store); whether validation already excludes `"`, `\`, `<`, `>` and newlines for these fields.
- **Secure pattern:** serializer libraries (automatic escaping) plus, as taught, allowlist validation of each value (allowed characters + maximum length).
- **Insufficient fixes / anti-patterns:** escaping only `"` (backslashes and `\u` escapes remain) [added]; denylisting the word `admin`.
- **Rating hints:** High when it enables privilege escalation (account type → admin) or price changes; Medium otherwise.
- **Fix constraints (for remediation tasks):** keep documents equivalent for legitimate data, especially if consumers verify signatures/hashes over them (field order, whitespace). Regression test: the value `x","account":"admin` ends up as one literal string field.

### INJ-13 — HTTP header / CRLF injection, response splitting

- **Classification:** Kingdom K1 (7PK "HTTP Response Splitting" [added]) · STRIDE T, S · CWE-113, CWE-93 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — modern runtimes reject CRLF
- **Course:** L04 App s49-57 (user data in response headers, typically the `Location` header of 30x redirects; injected CR/LF makes the browser see two responses, the attacker controls the second; also web-cache poisoning (Klein 2004); fix s57: "make sure that the attacker cannot insert carriage return (CR) and linefeed (LF) characters when the data is inserted by the web application into HTTP response headers"); Lab 8 Ch4 (login service copies `lang` verbatim into `Set-Cookie: lang=<value>;` → `EN%0d%0aSet-Cookie: LOGON=ok…` forges the WAF's trust cookies → admin; fix: strip CR/LF and control characters, never build headers by concatenation, make trust cookies unforgeable; insufficient: filtering only `username`, blocking the literal string "Set-Cookie").
- **Applies when:** request-derived data is written into HTTP response headers, cookies, redirects, outgoing request headers, or other line-based protocols (SMTP headers, raw sockets) [last two added].
- **Look for:**
  - `setHeader`/`addHeader`/`header()`/`res.setHeader`/`w.Header().Set`/`Response.Headers.Add` with request data; `sendRedirect(param)` / `Location` from input; cookie values from input (`new Cookie(name, value)`, `res.cookie`, `setcookie`); `Content-Disposition: attachment; filename="` + name.
  - Raw HTTP written on sockets (`out.write("HTTP/1.1 …\r\n" + …)`) in custom servers, proxies or gateways.
  - Outgoing request headers set from input (request splitting toward backends); mail headers (`To`, `Subject`, `From`) built from input (`mail($to, $subject, $msg, "From: " . $_POST['email'])`) [added].
  - Old runtime/framework versions that do not reject CR/LF in header values.
- **Language hints:**
  - Java/Kotlin: `response.setHeader(`/`addHeader(`, `sendRedirect(`, `new Cookie(` (modern containers reject CR/LF — verify version); JavaMail raw `setHeader`.
  - JS/TS (Node): `res.setHeader`, `res.writeHead`, `res.cookie`, `res.redirect` (Node core rejects CR/LF in header values: `ERR_INVALID_CHAR`); raw `net` sockets.
  - Python: `response.headers[…] =` (modern Werkzeug/Django reject newlines), raw WSGI `start_response`, `smtplib` messages built by concatenation.
  - PHP: `header("Location: " . $_GET['url'])` (PHP ≥ 5.1.2 blocks multiple headers per call — verify version), `setcookie`, `mail()` additional headers.
  - Go: `w.Header().Set` (net/http sanitizes newlines in values [added]); raw `conn.Write`.
  - C#: `Response.Headers.Add`, `Response.Redirect` (`enableHeaderChecking` default true in classic ASP.NET [added]).
  - Ruby: `response.headers[…] =`, `redirect_to params[:url]`, `cookies[:x] = params[:x]` (recent Rack rejects CR/LF).
  - C: hand-built responses `sprintf(buf, "Location: %s\r\n", input)`.
- **Pass criteria:** values written into headers, cookies and redirects are allowlist-validated (no CR, LF or other control characters) or encoded (cookie values URL-encoded); header APIs that reject CR/LF are used; no raw header construction with input.
- **Verify before reporting:** runtime/framework version behavior (most modern stacks reject CR/LF in header values → Info/hardening unless a raw path exists); the value comes from the request; the decoded form matters (`%0d%0a` after decoding, VAL-03).
- **Secure pattern:** allowlist (`lang` ∈ {`DE`, `EN`, `FR`}); `URLEncoder.encode` for cookie values; framework header APIs; redirects to server-side targets or allowlisted URLs (WEB).
- **Insufficient fixes / anti-patterns:** filtering one parameter only; blocking the literal `Set-Cookie`/`Location`; relying on a WAF in front (Ch4 defeated the WAF's own trust model); trusting unsigned identity cookies/headers between components (→ SESS/AUTHN).
- **Rating hints:** High when it forges security-relevant headers/cookies (Lab 8 Ch4: authentication bypass as admin) or poisons shared caches; Medium for reflected response splitting that needs user interaction; Info when the platform blocks CR/LF.
- **Fix constraints (for remediation tasks):** keep legitimate header values (non-ASCII file names → RFC 5987 `filename*=`); keep redirects for valid targets. Regression test: a value containing `%0d%0a` is rejected or ends up encoded in a single header; valid values unchanged.

### INJ-14 — LDAP and XPath injection [added]

- **Classification:** Kingdom K1 · STRIDE S, I, E · CWE-90 (LDAP Injection), CWE-643 (XPath Injection), CWE-652 (XQuery Injection) · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — LDAP/XPath rarer; ASVS L2
- **Course:** [added] — not covered by name. Course basis: injection into any interpreter (L04 P1 s11; L03 s9 "various injection attacks (command injection, SQL injection, XML injection, …)"); same root cause (string building) and fix principle (parameterized APIs, allowlists).
- **Applies when:** directory services (LDAP/Active Directory) or XPath/XQuery over XML are queried with input.
- **Look for:**
  - LDAP filters/DNs built by concatenation: `"(&(uid=" + user + ")(userPassword=" + pw + "))"`, `"cn=" + name + ",ou=…"`; authentication by search filter instead of bind; empty-password binds treated as success (anonymous bind) [added].
  - XPath built by concatenation: `"//user[name/text()='" + u + "' and password/text()='" + p + "']"`, `XPath.evaluate(expr)`, `SelectNodes(expr)`, `tree.xpath(f"…")`.
- **Language hints:**
  - Java/Kotlin: `DirContext.search(base, "(uid=" + u + ")", ctls)`; safe: `search(base, "(uid={0})", new Object[]{u}, ctls)`, Spring LDAP `LdapQueryBuilder.query().where("uid").is(u)`, `LdapEncoder.filterEncode`; XPath `xpath.compile("…" + u)` → safe: `XPathVariableResolver` with `$name`.
  - JS/TS (Node): ldapjs filter strings `` `(uid=${u})` `` → safe: `new EqualityFilter({ attribute: 'uid', value: u })`; `xpath.select("…" + u)`.
  - Python: `conn.search(base, f"(uid={u})")` → safe: `ldap3.utils.conv.escape_filter_chars(u)`; lxml `tree.xpath("//u[@n=$n]", n=u)` (safe).
  - PHP: `ldap_search($c, $base, "(uid=$u)")` → safe: `ldap_escape($u, '', LDAP_ESCAPE_FILTER)`; `DOMXPath::query("…$u")`.
  - Go: `fmt.Sprintf("(uid=%s)", u)` → safe: `ldap.EscapeFilter(u)`.
  - C#: `DirectorySearcher.Filter = "(uid=" + u + ")"` → safe: an LDAP filter encoder; `XPathNavigator.Select("…" + u)` → safe: XPath variables via a custom `XsltContext`.
  - Ruby: `Net::LDAP::Filter.construct("(uid=#{u})")` → safe: `Net::LDAP::Filter.eq('uid', u)`; Nokogiri `xpath("//u[@n=$n]", nil, n: u)` (safe).
- **Pass criteria:** filters and XPath expressions are built with parameter/variable APIs or context-correct escaping (LDAP filter escaping differs from DN escaping) plus allowlist validation of identifiers; LDAP authentication uses a bind with a non-empty password.
- **Verify before reporting:** data is untrusted; escaping matches the context (filter vs DN).
- **Secure pattern:** parameterized filters (`{0}` placeholders), filter builders, XPath variables; usernames validated with an allowlist (e.g. `^[a-z0-9._-]{1,64}$`).
- **Insufficient fixes / anti-patterns:** escaping only `*`; SQL-style quote doubling.
- **Rating hints:** High for authentication bypass or directory data disclosure; Medium otherwise.
- **Fix constraints (for remediation tasks):** keep intended wildcard searches by escaping user input and adding `*` server-side. Regression test: usernames `*` and `)(` are treated literally.

### INJ-15 — Log injection / forging

- **Classification:** Kingdom K1 (7PK "Log Forging" [added]) / K5 · STRIDE R, T · CWE-117 · OWASP A09:2025 Security Logging and Alerting Failures (A09:2021) · typically a *bug*
- **Tier:** P2 — log injection; ASVS 16.4.1 L2
- **Course:** mostly [added]. Course basis: L04 App s18-22 (attack detection relies on logged failed logins and validation failures — forged lines undermine it); L10 (repudiation threats: log manipulation); L04 App s57 and Lab 8 Ch4 (the CR/LF principle); L04 P2 (XSS payloads execute for every viewer — HTML log viewers).
- **Applies when:** request-derived data is written to logs, audit trails or SIEM pipelines.
- **Look for:**
  - Raw user input in log messages: `log.info("Login failed for user " + username)`, `logger.warning(f"… {request.args}")`, `console.log(req.body)`, `error_log($_GET[…])`.
  - Unstructured text logs without CR/LF neutralization (forged entries), ANSI escape sequences reaching terminals, HTML log/admin viewers rendering entries unescaped (stored XSS → XSS module).
  - Logging frameworks evaluating lookups in message content (Log4j 2 message lookups in vulnerable versions, Log4Shell CVE-2021-44228) [added]; the version itself → CFG.
  - User input used as the format string (`syslog(prio, input)` in C → MEM).
- **Language hints:**
  - Java/Kotlin: `logger.info("… " + input)`; vulnerable Log4j 2 versions; safe: parameterized `logger.info("user={}", input)` + JSON layout or `%enc{%m}{CRLF}` (Log4j 2) / logback `%replace(%msg){'[\r\n]', '_'}`.
  - JS/TS (Node): `` console.log(`… ${req.body.x}`) ``, winston/pino messages built from input; safe: structured `logger.info({ user: x }, 'login failed')` (JSON escapes newlines).
  - Python: `logging.info("… %s" % x)` or f-strings; safe: `logging.info("user=%r", x)` or a JSON formatter.
  - PHP: `error_log("… " . $_POST['u'])`; Monolog `LineFormatter` with inline line breaks allowed.
  - Go: `log.Printf("… %s", x)`; safe: `%q`, `log/slog` JSON handler.
  - C#: `_logger.LogInformation("… " + x)`; safe: message templates `LogInformation("user {User}", x)` + JSON sink.
  - Ruby: `Rails.logger.info("… #{params[:x]}")`; safe: structured JSON logging (e.g. lograge).
  - C: `fprintf(log, "%s\n", input)` without CR/LF neutralization; `syslog(LOG_INFO, input)` (format string → MEM).
- **Pass criteria:** untrusted data written to logs is neutralized (CR/LF/control characters encoded, or structured JSON logging); the logging framework does not evaluate lookups in messages; log viewers output-encode entries.
- **Verify before reporting:** the logger layout/encoder (JSON encoders escape newlines); whether logs are used for security/audit or viewed in HTML; secrets in logs belong to DATA/ERR.
- **Secure pattern:** structured logging with field values; encode CR/LF (`\r` → `\\r`); limit the length of logged values; patched logging libraries.
- **Insufficient fixes / anti-patterns:** removing only `\n` (`\r`, U+2028/U+2029 remain); masking passwords only.
- **Rating hints:** usually Low-Medium (repudiation, misleading forensics); High when a log viewer XSS targets admins; Critical when the logging library evaluates input (Log4Shell).
- **Fix constraints (for remediation tasks):** keep log formats parseable by existing monitoring (field names, timestamps). Regression test: a username containing `\r\n` produces exactly one log record with escaped characters.

### INJ-16 — Injection amplifiers: multi-statements, DB and process privileges

- **Classification:** Kingdom K3 Security Features / K* Environment (defense in depth) · STRIDE E, I · CWE-250 (Execution with Unnecessary Privileges), CWE-272, CWE-209 · OWASP A02:2025 Security Misconfiguration (A05:2021) · typically a configuration *flaw*
- **Tier:** P3 — amplifiers are defense in depth
- **Course:** L04 P1 s28-29 (stacked queries are possible with `executeBatch()`-style multi-statement APIs); L04 P1 s44 ("Access the database with minimal privileges (principle of least privilege)"; "avoid disclosing detailed database error information to the user"); L08 v01, slide "Data Model (2)" (`GRANT SELECT ON marketplace.*`, `INSERT, DELETE` only on `Product`/`Purchase`: the attacker "cannot execute any commands (e.g., DROP, ALTER…) that have not been granted" — yet `SELECT` on the whole schema still exposed the `User` hashes); L08 v02 (an exception page revealed the full SQL statement and aided exploitation); L04 P1 s51-52 (OS command injection as root = remote root shell; run with minimal privileges); L01 s15 (Heartland: SQLi escalated to OS commands); Lab 2 attack 1 (running as non-root removes the capability, not the vulnerability); Lab 8 Ch2 (egress filtering would have blocked the reverse shell); Exam Q2d.
- **Applies when:** the code contains interpreter sinks covered by this module (SQL, OS commands, code evaluation, NoSQL) — this check rates what an injection in them could escalate to. The general least-privilege review of DB accounts and process users belongs to CFG-06/CFG-07 (and AUTHZ-16).
- **Look for:**
  - Multi-statement mode enabled without need: `allowMultiQueries=true`, `multipleStatements: true`, `multiStatements=true`, `mysqli_multi_query`, batch APIs fed with built strings (stacked queries, L04 P1 s28-29).
  - DB features that turn SQLi into file or OS access and are available to the application account: `xp_cmdshell`, MySQL `FILE` privilege (`LOAD_FILE`, `INTO OUTFILE`), PostgreSQL superuser / `COPY … PROGRAM`, Java/CLR stored procedures [added]; schema ownership or DDL rights (`DROP`/`ALTER` possible).
  - Server-side scripting enabled in data stores reached by NoSQL sinks (MongoDB `javascriptEnabled`, Redis `EVAL`, Elasticsearch inline scripts) [added].
  - Command-executing or code-evaluating processes running as root or with broad sudo rights; shells and network tools in the runtime image; no egress restriction for the app server (reverse shells, Lab 8 Ch2).
  - Interpreter error details (SQL text, parser/driver messages) returned to clients, which make injection easier to find and exploit (full error-handling review → ERR-02).
- **Language hints:**
  - Java/Kotlin: JDBC URL `allowMultiQueries=true`; `spring.datasource.username=root`; `spring.jpa.hibernate.ddl-auto=update|create` (runtime DDL rights); `server.error.include-message=always` exposing `SQLException` text.
  - JS/TS (Node): `mysql.createConnection({ user: 'root', multipleStatements: true })`; `res.status(500).send(err.sqlMessage)`.
  - Python: `DATABASES = {… 'USER': 'postgres'}`; `return str(e)` from DB exceptions in handlers.
  - PHP: `new PDO($dsn, 'root', …)`, `mysqli_multi_query(`, `echo mysqli_error($c)`.
  - Go: DSN `root:@tcp(…)/db?multiStatements=true`; `http.Error(w, err.Error(), 500)` with driver errors.
  - C#: connection string `User Id=sa`; `sp_configure 'xp_cmdshell', 1` in setup scripts.
  - Ruby: `database.yml` `username: root`; rescue blocks rendering `e.message` of `ActiveRecord::StatementInvalid`.
  - SQL scripts / infrastructure: `GRANT ALL PRIVILEGES`, `GRANT FILE`, `ALTER ROLE … SUPERUSER`; Dockerfile without `USER`; `sudo java …` in start scripts.
- **Pass criteria:** for every interpreter sink, the surrounding features cannot escalate an injection: multi-statements disabled, the application DB account has no DDL/file/OS-command capability, server-side scripting in data stores is disabled, command-executing processes run unprivileged with restricted egress, and interpreter errors reach clients only as generic messages.
- **Verify before reporting:** grants, DB server settings and process users often live outside the repository (DBA scripts, deployment) → mark not_verified and state the assumption rather than fail; only report here when an interpreter sink exists — a pure least-privilege gap without an injection context goes to CFG-06/CFG-07.
- **Secure pattern:** dedicated application DB user with minimal grants (course: `CREATE USER 'marketplace'…; GRANT SELECT ON marketplace.* …; GRANT INSERT, DELETE ON marketplace.Product …`), separate migration user, multi-statements off, non-root runtime with egress filtering, generic error page/handler.
- **Insufficient fixes / anti-patterns:** least privilege **instead of** fixing the injection ("removing capability ≠ removing vulnerability", Lab 2 attack 1); hiding errors only (blind SQLi still works, Lab 3.3); `SELECT` on the whole schema while restricting writes (hashes and card data remain readable, L08 v01).
- **Rating hints:** rates the amplification gap: Medium when it raises the impact of a confirmed injection (SQLi → OS commands as in Heartland; command injection as root), Low otherwise; also use it to adjust the impact of INJ-01..INJ-06 and INJ-11 findings.
- **Fix constraints (for remediation tasks):** list every statement the application runs (incl. migrations, batch jobs, reports) before reducing grants or disabling multi-statements; run the full test suite against the restricted account. Regression test: application tests pass with the restricted DB user; a stacked statement and a `DROP TABLE` with the application account fail.

### INJ-17 — Other interpreters (CSV, mail, regex, query DSLs) [added]

- **Classification:** Kingdom K1 · STRIDE T, D · CWE-1236 (CSV Injection), CWE-93 (CRLF in mail headers), CWE-1333/CWE-625 (regex from input), CWE-943 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — mixed L2/L3 sinks, quick grep
- **Course:** [added] — not covered. Course basis: injection into any interpreter (L04 P1 s11) and allowlisting before inserting data into structured formats (L04 P1 s59).
- **Applies when:** the application exports CSV/spreadsheets, sends mail with user-influenced headers, builds regexes or search queries from input, or forwards input into another query language (GraphQL, Elasticsearch/Lucene, OData, SPARQL, JQL, Solr); also LaTeX rendering, raw cache/mail protocol commands and XSLT processing [added].
- **Look for:**
  - CSV/XLSX exports of user-controlled fields that may start with `=`, `+`, `-`, `@`, TAB or CR (formula execution when opened in a spreadsheet).
  - Regexes compiled from input: `new RegExp(userInput)`, `re.compile(user)`, `Pattern.compile(user)`, `preg_match($user, …)` (ReDoS; PHP `/e` in old versions).
  - Mail headers built by concatenation (`mail()` additional headers, raw `MimeMessage.setHeader`, `smtplib` messages assembled as strings).
  - Lucene/Elasticsearch `query_string` with raw user syntax on sensitive indices; server-side GraphQL query strings built by concatenation; OData `$filter` passed through to a backend.
  - LaTeX documents built from user input and compiled server-side: `\input`, `\include`, `\write18`, `--shell-escape`/`shell_escape = t` (ASVS 5.0 1.2.8) [added].
  - Cache and line-protocol commands with user data in keys or values: memcached text protocol or raw Redis commands built by concatenation (CR/LF injects further commands) (ASVS 5.0 1.3.9) [added].
  - SMTP/IMAP commands assembled from input (`MAIL FROM:`/`RCPT TO:` lines, IMAP `SEARCH`/`SELECT` with mailbox names from users) (ASVS 5.0 1.3.11) [added].
  - User-supplied XSLT stylesheets compiled and run (`TransformerFactory.newTransformer(userXsl)`, `lxml.etree.XSLT(user)`, `XslCompiledTransform` with `EnableScript`): XSLT can read files, call extension functions and run code (ASVS 5.0 1.3.5) [added].
- **Language hints:**
  - Java/Kotlin: `Pattern.compile(userInput)` (safe: `Pattern.quote`), OpenCSV/Apache POI writing raw cell values, `QueryBuilders.queryStringQuery(userInput)`.
  - JS/TS (Node): `new RegExp(req.query.q)` (safe: escape with a regex-escape helper), `csv-stringify` without formula escaping, GraphQL query template literals with input.
  - Python: `re.compile(user)` (safe: `re.escape`), `csv.writer` rows from user data, `smtplib.sendmail` with built headers (safe: `email.message.EmailMessage`).
  - PHP: `preg_match($_GET['p'], …)` (safe: `preg_quote`), `fputcsv` without formula neutralization, `mail()` with `$_POST` in headers.
  - Go: `regexp.Compile(user)` (linear-time RE2, but still validate length) (safe: `regexp.QuoteMeta`), `encoding/csv` writer.
  - C#: `new Regex(userInput)` (safe: `Regex.Escape` + `matchTimeout`), CsvHelper raw fields, `MailMessage.Headers.Add` with input.
  - Ruby: `Regexp.new(params[:q])` (safe: `Regexp.escape`), `CSV.generate` with user data, `Mail` headers from input.
- **Pass criteria:** exported cells starting with formula characters are neutralized and properly quoted; user text used in regexes is escaped (or a linear-time engine with length limits is used); mail headers are validated against CR/LF and set via library APIs; query DSLs are built with structured builders/parameters; LaTeX runs without shell escape and with user text escaped; cache, SMTP and IMAP commands go through client libraries that encode arguments; users cannot supply XSLT [added].
- **Verify before reporting:** CSV injection matters when exports containing other users' data are opened in spreadsheet software; check for existing escaping helpers.
- **Secure pattern:** library builders and DSL-specific escaping functions; allowlists for searchable fields; prefix `'` for formula-leading cells.
- **Insufficient fixes / anti-patterns:** stripping `=` only; partial regex escaping.
- **Rating hints:** mostly Low-Medium; High for mail header injection that turns the app into a spam relay or for DSL injection exposing other tenants' data.
- **Fix constraints (for remediation tasks):** keep exports machine-readable (prefixing changes cell values — apply only to cells starting with formula characters and document it). Regression test: a cell value `=1+1` is exported as text.

### INJ-18 — Prototype pollution and object-attribute pollution [added]

- **Classification:** Kingdom K1 · STRIDE T, E (D) · CWE-1321 (Improperly Controlled Modification of Object Prototype Attributes), CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes) · OWASP A05:2025 Injection (A03:2021), A08:2025 Software or Data Integrity Failures (A08:2021); ASVS 5.0 15.3.6 · typically a *bug*
- **Tier:** P2 — sinks are grep-able, but exploitability needs gadget and data-flow reasoning; ASVS L2
- **Course:** [added] — not covered. Course basis: attacker-controlled structure changes semantics (JSON duplicate-key injection, L04 P1 s54); never trust the shape of input (L06 s29).
- **Applies when:** JavaScript/TypeScript (server or browser) merges, clones or sets object properties from request, URL, JSON or config data; or Python code sets attributes recursively from JSON/dicts.
- **Look for:**
  - Recursive merge/clone/set on request data without filtering `__proto__`, `constructor` and `prototype`: old lodash `merge`/`defaultsDeep`/`set`/`setWith`/`zipObjectDeep`, jQuery `$.extend(true, …)`, `deepmerge`, `hoek.merge`, `dot-prop`/`object-path` `set`, hand-written `for (k in src)` merges.
  - Attacker-chosen key paths: `obj[a][b] = v`, `set(obj, req.body.path, v)`, nested-object query parsing (`qs` with `allowPrototypes: true`, `extended: true` body parsers) feeding merges.
  - Gadgets that turn pollution into impact: `child_process` options (`shell`, `env`, `NODE_OPTIONS`, `execArgv`), template compile options (EJS `outputFunctionName`/`escapeFunction`, Pug/Handlebars compile options), authorization checks of the form `if (user.isAdmin)`, client-side config objects read as `opts.x || default` that reach `innerHTML` or script URLs (client-side prototype pollution → XSS).
  - Python class pollution: recursive `setattr`/`__dict__.update` merges from JSON that accept `__class__`, `__init__`, `__globals__` or other dunder keys.
  - Hardening absent: no `Map`/`Object.create(null)` dictionaries, no `Object.freeze(Object.prototype)` or `--disable-proto=delete`, no schema rejecting unknown keys.
- **Language hints:**
  - JS/TS (Node and browser): `_.merge(`, `_.defaultsDeep(`, `_.set(obj, userPath`, `$.extend(true,`, `deepmerge(`, `JSON.parse` output (keeps `__proto__` as an own key) passed into any of these, `for (const k in src) target[k] = …`, `qs.parse(x, { allowPrototypes: true })`; safe: `Map`, `Object.create(null)`, key filters for `__proto__`/`constructor`/`prototype`, zod/ajv schemas with `additionalProperties: false`, `structuredClone`.
  - Python: `def merge(src, dst): … setattr(dst, k, v)` recursing on `hasattr(dst, k)`; `obj.__dict__.update(request.json)`; pydash `set_(obj, user_path, v)`; safe: pydantic models with `extra='forbid'`, explicit field copies.
  - Ruby: `instance_variable_set("@#{params[:k]}", v)`, `send("#{params[:k]}=", v)` (→ INJ-06 for dispatch); safe: permitted params.
  - PHP/Java/C#/Go: no prototype chain; object-attribute pollution here is mass assignment (→ AUTHZ-07).
- **Pass criteria:** user-controlled keys never reach recursive merge/set or attribute setters without schema allowlisting or key filtering (`__proto__`, `constructor`, `prototype`, dunder names); dictionaries keyed by user data use `Map` or null-prototype objects; merge libraries are at versions that block prototype keys.
- **Verify before reporting:** the merged object really contains attacker-shaped nested data (JSON body, nested query parsing, URL fragment parsers on the client); library version (lodash ≥ 4.17.21 and current `deepmerge`/jQuery ≥ 3.4 block `__proto__` in the listed functions; outdated versions → CFG for the version, here for the reachable flow); name a gadget or say "no gadget found" and rate lower; flat assignment of whitelisted fields is mass assignment (AUTHZ-07), not pollution.
- **Secure pattern:** validate the body against a strict schema first (unknown keys rejected); build new objects from allowlisted fields; use `Map`/`Object.create(null)` for user-keyed dictionaries; filter dangerous keys in any custom merge; optionally run Node with `--disable-proto=delete` and freeze `Object.prototype` as defense in depth.
- **Insufficient fixes / anti-patterns:** filtering only `__proto__` (`constructor.prototype` remains); checking keys only at the top level of a recursive merge; `hasOwnProperty` checks on the target instead of the key; relying on `Object.freeze` of a single object.
- **Rating hints:** Critical/High when a server-side gadget gives RCE (child_process, template options) or an authorization bypass; High for client-side pollution leading to DOM XSS by link; Medium for denial of service (polluted `toString`/`length` crashing every request); Low when no gadget is reachable.
- **Fix constraints (for remediation tasks):** keep merge semantics for legitimate nested settings (deep defaults, partial updates); when switching to `Map`, update all readers (`map.get` instead of property access) and JSON serialization. Regression test: a body `{"__proto__": {"polluted": 1}}` and `{"constructor": {"prototype": {"polluted": 1}}}` leaves `({}).polluted` undefined; legitimate nested updates still merge.

## Course lessons & pitfalls (quick reference)
- **Root cause = string concatenation** of untrusted data into interpreter input; fix the construction, not the data (L04 P1 s12, s44; L03 s4).
- **Prepared statements are "the fundamentally right approach"** for SQL; validation alone fails because names legitimately contain `'` (O'Brian) (L04 P1 s44; L08 v02).
- **Numeric contexts need no quote** (`10 UNION SELECT …`, L04 P1 s27), so quote escaping does not help; bind the LIKE wildcard as part of the value (`"%" + d + "%"`), never in the SQL text (L08 v02).
- **An ORM is not automatically safe:** `createQuery`/`createNativeQuery` with concatenation is SQLi; use repositories and named parameters (L08 v03).
- **Concatenation with an `int` is "only a security bug" — fix it anyway**; later changes make it exploitable (L08 v02).
- **Identifiers (ORDER BY, column/table names) cannot be bound** → map them from an allowlist.
- **OS commands, ranked fixes:** don't call the OS (I/O classes) → strict allowlist + max length → least privilege. `"/bin/sh", "-c"` + concatenation is the classic exam pattern; quoting the argument or partial transformations do not help (L03 s3-4; L04 P1 s49-52; Lab 2 attack 8; Exam Q2c).
- **XXE: configure the parser** (no DOCTYPE/external entities) and prefer JSON; backends may accept XML even if the client sends JSON; one XXE gave both file read and SSRF (L04 P1 s56-59; Lab 3.4-3.5).
- **Header injection: block CR/LF in every header value**; one forgotten parameter (`lang`) defeated a WAF-based login (L04 App s57; Lab 8 Ch4).
- **Never evaluate request data as code**; keyword blacklists fail, and async/blind execution is still exploitable out of band (Lab 8 Ch2).
- **Not fixes:** WAF/IPS (L01 s20-22; L11 s14 notes), DB encryption (App s9), hashing passwords or row-count checks against SQLi login bypass (P1 s13/s15 notes), hiding error messages (blind SQLi, Lab 3.3).
- **Least privilege limits damage** (no DROP/ALTER, non-root process) but removing the capability does not remove the vulnerability (L08 v01; Lab 2 attack 1; Exam Q2d).
- **Tools miss framework-specific sinks** (Spring JDBC, Thymeleaf) → trace them manually (L04 P3 s42).
- **Verify in the backend:** after the fix, an INSERT payload "still seems to work" but is stored literally — that is a validation issue, not SQLi (L08 v02).

## Boundaries
- **VAL** owns the quality of validation (allowlists, decode-before-validate, bounds, regex correctness, client-controlled state). INJ rates the sink; cite the VAL check when weak validation is part of the chain.
- **XSS** owns HTML/JS output contexts, template auto-escaping (`th:utext`), DOM sinks such as browser `eval`/`innerHTML` (XSS-05), client-side template injection (XSS-16) and stored XSS fed by injection. INJ-10 covers only server-side injection into template **source**.
- **FILE** owns path traversal, file inclusion via user paths (`include`, `require`, template paths; FILE-06), uploads and SSRF in general (FILE-07/FILE-08/FILE-10); XXE-based SSRF is reported in INJ-08 with a cross-reference.
- **WEB** owns open redirects (WEB-09), CORS, CSRF and security headers; INJ-13 covers only CR/LF in header values.
- **AUTHZ** owns mass assignment/over-posting (AUTHZ-07) and IDOR; **SESS/AUTHN** own token and cookie integrity (JWT `alg:none`, unsigned trust cookies between components as in Lab 8 Ch4).
- **ERR** owns error-message leakage (ERR-02) and logging coverage. ERR-12 also lists log injection: report injection of untrusted data into log content at the write site under INJ-15 and cross-reference ERR-12 (log integrity, protection and viewers stay in ERR).
- **CFG** owns the general least-privilege review of DB accounts and process users (CFG-06/CFG-07, also AUTHZ-16), vulnerable library versions (Log4j, XML parsers, YAML libraries) and container/OS hardening; INJ-16 only rates what an existing injection sink could escalate to. **DATA** owns secrets revealed through injection.
- LLM prompt injection and model output wiring: see module AI (17-llm-and-agents.md).
- **MEM** owns C format strings (`printf(user)`, MEM-03) and buffer overflows; **MOB** owns mobile-client specifics (WebView bridges, content providers); **DESIGN** owns architecture decisions such as shell-based integrations.
