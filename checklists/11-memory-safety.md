---
id: MEM
title: Memory Safety (Buffer Overflows and Native Code)
version: 1.1
applies_when: The project contains C, C++, Objective-C or assembly code, unsafe Rust, or native interop (cgo, JNI, P/Invoke, Python ctypes/cffi/C extensions, Node native addons, other FFI); na for purely memory-safe code without native components of its own.
course_refs: L01/s25; L02/s13; L03 K1, K2, K6, K* (L03/s9, s10, s16-17, s19); L05/s4-s23, s32; Lab 2 (unbounded reads, least privilege); Lab 6 (secretfunction, secretfile, heartbeat, login); Exam Q2a-b
standards: CWE-119; CWE-787; CWE-125; CWE-120; CWE-134; CWE-190; CWE-369; CWE-416; CWE-676; CWE-843; OWASP ASVS 5.0 V1.4 (4.0 V5.4; 4.0 V14.1.2 has no 5.0 equivalent); OpenSSF Compiler Options Hardening Guide; CISA/NSA Memory Safe Languages (2025); SEI CERT C; CWE Top 25 2025
---

# Memory Safety (Buffer Overflows and Native Code)

## Mindset
The course defines a buffer overflow as a program that **writes or reads** data beyond the end of
an allocated buffer [L05/s4]. It can only happen where the language does not check bounds at runtime
(C, C++, Objective-C, assembly, `unsafe`/native code). Managed runtimes remove the application-level
overflow, but the VM and native libraries underneath are C/C++ and can still be vulnerable [L05/s10].
The root cause is missing input validation: the code assumes the peer sends at most N bytes, which
holds for the official client, but "attackers usually do not use the 'official' client programs"
[L05/s14 notes]. A defect becomes a vulnerability once an attacker controls the copied data (argv,
local input and above all network data, which makes it remote) [L05/s13]. "Using sound programming
techniques is the only countermeasure that really works" [L05/s32]: check bounds on every buffer
access and avoid dangerous functions. Canaries, NX, ASLR and FORTIFY are defense in depth. They may
be switched off, can be bypassed and terminate the program, and they do nothing against read
overflows, format-string reads or overwrites of adjacent data [L05/s20]. Never downgrade a real
overflow because protections exist, and never assume they are on [Lab 6 §3].

## Hunting method
Auditors work read-only: do not build, run or fuzz the target. Sanitizer and fuzzing advice below
is for the remediation and regression tests.
1. **Inventory native code and boundaries.** List files by extension (`.c .h .cc .cpp .cxx .hpp .m
   .mm .s .S .asm`) plus `unsafe` in Rust (`unsafe {`, `unsafe fn`, `extern "C"`), Go `import "C"`
   / `unsafe.Pointer`, Java `native` methods / `JNIEXPORT`, Python `ctypes`/`cffi`/`.pyx`/C
   extensions (`PyArg_Parse`), Node `binding.gyp`/`napi_`/`Nan::`, and C# `unsafe`/`[DllImport]`/
   `stackalloc`/`Marshal.`. Keep first-party code apart from vendored libraries. For vendored
   libraries, note the name and version and pass them to CFG.
   See `reference/languages/<lang>.md#memory-safety--native-interop`.
2. **Map the sources and note which are remotely reachable:** `argv`, `getenv`, stdin (`fgets`,
   `read(0, …)`), sockets (`recv`, `recvfrom`, `read` on socket fds, `SSL_read`), files and format
   parsers (headers, length fields, TLV), IPC and shared memory, and data passed in from managed code
   across FFI.
3. **Enumerate sinks with Grep. Do not sample:**
   - the dangerous functions in the quick reference below;
   - every `memcpy/memmove/memccpy/strncpy/strncat/snprintf` with a non-constant length;
   - array indexing and pointer arithmetic with a variable index, and loops that write into buffers;
   - `malloc/calloc/realloc/alloca` and VLAs with a computed size;
   - `printf`-family calls with a non-literal format;
   - `free`/`delete`.
4. **For every write or read sink, establish three things:** the capacity of the destination (from
   the declaration or allocation), the maximum source length or index on every path, and the guard
   that enforces it. The guard must be in the same units, come before the access, and not overflow
   itself. Follow every length that comes from input, including protocol length fields and counters
   that accumulate in loops.
5. **Review lifetimes, initialization and error paths:**
   - allocation and free pairing, including early returns and `realloc` failure;
   - ownership across FFI;
   - use after free or close;
   - uninitialized locals and structs that are sent out;
   - ignored return values;
   - secrets left in memory.
6. **Read the build configuration** (`Makefile`, `CMakeLists.txt`, `meson.build`, `configure.ac`,
   `build.rs`, `Cargo.toml` profiles, `setup.py`, `binding.gyp`, Dockerfiles, CI scripts,
   packaging specs):
   - which hardening and warning flags are set, and which flags disable them;
   - whether static analysis, sanitizer jobs or fuzz targets exist.
7. Decide every check (pass / fail / partial / na / not_verified) with file:line evidence. Each
   finding states:
   - the source → sink path;
   - buffer capacity versus maximum input;
   - whether the attacker controls the data;
   - which protections would or would not help [L05/s20].

## Checks

### MEM-01 — Bounds check before every buffer write (stack and heap write overflow)

- **Classification:** Kingdom K1 Input Validation and Representation [L05/s4] · STRIDE T, E, D · CWE-787, CWE-121, CWE-122, CWE-120 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*. It is a *flaw* if an input channel has no length limit in its design at all.
- **Tier:** P1 — out-of-bounds write, Top 25 #5
- **Course:**
  - The `strcpy(shortBuf, longBuf)` example [L05/s11] is a bug but not a vulnerability, because the data is fixed [L05/s13].
  - The network `processData()` loop is a vulnerability [L05/s14]: it does `memcpy(buffer + position, tempBuffer, count); position += count;` into `char buffer[256]` without any check, so "it doesn't matter whether the user has entered 5 or 5000 bytes" (notes).
  - Consequences: modify program flow, crash, inject code that "is run with the privileges of the exploited program" [L05/s4, s15-16].
  - Lab 6 §3 (secretfunction): `strcpy(buff, args)` from `argv[1]` into `char buff[12]`.
  - Lab 6 §4 (secretfile): `memccpy(message+pos, buf, '\0', count)` accumulates network data with no bound on `pos`.
  - Exam Q2a: `strcpy(entered, input)` into `char entered[16]`.
  - Fix taught: "make sure no more than 256 bytes are written into buffer by checking this before every call of memcpy" [L05/s17]. Also "Check the length of target buffers before writing to them" [L02/s13].
- **Applies when:** C/C++/Obj-C/assembly or `unsafe`/native code writes into arrays or buffers.
- **Look for:**
  - Copy, concatenation or formatting into a fixed-size array (`char buf[N]`, struct member arrays, static/global buffers) without proof that the source length fits the capacity. Calls to check: `strcpy`, `strcat`, `sprintf`, `memcpy`, `memmove`, `memccpy`, `bcopy`, and also `strncpy`/`strncat`/`snprintf` whose size argument is not the destination's capacity.
  - Receive or parse loops that accumulate into one buffer (`pos += n` followed by `memcpy(dst + pos, …)`) with no `pos + n <= capacity` test before each copy. Each single `recv(…, 12, 0)` into a 12-byte temporary buffer is safe; the accumulation is the bug [L05/s14].
  - Index writes `buf[i] = c` in loops bounded by the input (`while ((c = getchar()) != '\n')`, `for (i = 0; i < len; i++)` with `len` from input) instead of by the capacity.
  - Lengths derived from the source: `strncpy(dst, src, strlen(src))`, `memcpy(dst, src, sizeof src)`. Also `sizeof(ptr)` used as a buffer size, and units mixed up (element count vs. bytes, `wchar_t` vs. `char`).
  - Heap buffers whose allocated size and written size are computed differently, e.g. `malloc(len)` followed by a write of `len + 1` or header + payload.
  - C++: `operator[]` on `std::vector`/`std::array`/`std::string` with an index from input; `std::copy` into a fixed array; `strcpy` from `c_str()`; writes through `data()` beyond `size()`.
- **Language hints:** C/Obj-C `strcpy(buf, argv[1])`, `memcpy(buf + pos, tmp, n)` inside `recv` loops, `[data getBytes:buf length:n]` with attacker-controlled `n` · C++ `v[i]` vs `v.at(i)`, raw arrays inside classes · Rust only inside `unsafe` (`get_unchecked_mut`, `ptr::copy_nonoverlapping`, `Vec::set_len`, `slice::from_raw_parts_mut`) · Go `unsafe.Pointer` arithmetic, cgo `C.memcpy` · C# `unsafe`/`fixed`/`stackalloc`/`Marshal.Copy` · Python C extensions copying `s#`/`y#`/`Py_buffer` data into fixed C arrays · Node addons copying `napi_get_buffer_info` data into fixed buffers.
- **Pass criteria:**
  - On every path, each buffer write is preceded by a check against the destination capacity in the same units, or uses an API that takes the destination size, with truncation handled.
  - Accumulation loops test `pos + count <= capacity` (written so it cannot overflow; see MEM-07) before each copy, or clamp the count the way the fixed Lab 6 heartbeat `readRequest` does: `if (pos + count > requestLength) count = requestLength - pos;`.
- **Verify before reporting:**
  - Does the attacker control the data (argv, stdin, environment, file, socket)? Fixed data is "just a programming error, but no vulnerability" [L05/s13]. Report it as a low/info bug.
  - Check the real sizes: a `#define`, `sizeof` or earlier allocation may make the write safe.
  - Look for caps applied earlier in callers or framing code, and for dead or test-only code.
  - Do not accept "the client never sends more than N" as a control [L05/s14 notes].
- **Secure pattern:**
  - Preferred: validate the length first and reject: `if (count > sizeof buffer - pos) { /* reject */ } memcpy(buffer + pos, tmp, count); pos += count;`
  - Acceptable: a size-bounded API given the destination size, with the result checked (`snprintf(dst, sizeof dst, "%s", src)` → MEM-10).
  - In C++, `std::string`/`std::vector` with `.at()`/`push_back`.
  - Long term: a memory-safe language [L05/s10].
- **Insufficient fixes / anti-patterns:**
  - Relying on canaries/ASLR/NX/FORTIFY instead of a bounds check [L05/s20].
  - Enforcing a maximum length only in the client or UI [L05/s14 notes].
  - Checking the length after the copy, or against the wrong buffer.
  - `strncpy(dst, src, strlen(src))`.
- **Rating hints:**
  - Network-reachable write overflow with attacker-controlled data: likelihood high × impact high (code runs with the program's privileges [L05/s16]) → critical. Behind authentication → high.
  - Local argv/stdin of an unprivileged tool → likelihood low/medium. Raise it if the program is setuid or runs as a service (MEM-15).
  - Fixed data → info.
  - Do not lower the rating because hardening is enabled [L05/s20].
- **Fix constraints (for remediation tasks):**
  - Keep wire and file formats and the accepted lengths for legitimate input.
  - Choose reject or truncate to match the protocol. Truncating security-relevant strings (paths, commands, identifiers) can create new bugs, so reject in those cases.
  - Keep struct layouts and the ABI.
  - Regression test: inputs of exactly capacity, capacity+1 and much larger, in a test build with `-fsanitize=address`.

### MEM-02 — Untrusted length fields and read overflows (Heartbleed)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE I (D) · CWE-125, CWE-126, CWE-130, CWE-805 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*
- **Tier:** P1 — read overflow, Top 25 #8
- **Course:** Lab 6 §5 heartbeat server:
  - The server reads `unsigned short payloadLength = 256 * request[0] + request[1];` from the client and calls `send(csd, request, PAYLOAD_LENGTH_SIZE + payloadLength, 0)` without comparing it to the bytes actually received. This discloses adjacent heap memory; in the lab, that was earlier requests' session IDs, credentials and card data.
  - Heartbleed (CVE-2014-0160) was exploitable for over two years and leaked decrypted TLS data and sometimes the server's private key.
  - "Read overflows are less well known than overflows related to writing, but can have a major security impact."
  - Fix taught: check "that the payload length field in the request is not greater than the combined length of the payload and the padding".
  - The OS and compiler countermeasures are useless here (Lab 6 §5 summary; reason 2 in [L05/s20]).
- **Applies when:** native code parses input that carries length, count or offset fields, or reads from buffers using indices derived from input.
- **Look for:**
  - Length, count or offset fields parsed from input (`ntohs`/`ntohl`, `buf[0] << 8 | buf[1]`, `*(uint32_t *)p`, TLV/ASN.1/image/archive headers) used as the size of `send`/`write`/`fwrite`/`memcpy`/response output without comparing them to the number of bytes actually received or allocated.
  - `memcpy(out, in + off, len)` with no check that `off + len <= in_len`.
  - String functions on data that may not be NUL-terminated (`strlen`, `strcpy`, `%s` on a raw `recv` buffer). This is an over-read (see MEM-06).
  - Table reads `table[idx]` with `idx` from input, negative or `>= size` (lookup tables, jump tables, state arrays).
  - Echo or reflection features (heartbeat, ping/keep-alive, debug echo, "return what you sent"): check these first.
  - Pointer-walking parsers (`while (*p != ';') p++;`) that have no end pointer or remaining-length counter.
- **Language hints:** C/C++ `send(fd, buf, hdr_len, 0)`, `memcpy(dst, pkt + off, field_len)` · Obj-C `[NSData dataWithBytes:p length:fieldLen]` · Rust `unsafe { slice::from_raw_parts(p, len) }` with `len` from input · Go `C.GoBytes(p, C.int(n))`, `unsafe.Slice(p, n)` · Python ctypes `string_at(addr, n)`, `memmove` · JNI `GetByteArrayRegion(env, arr, 0, n, buf)` with an unchecked `n` · Node addons reading `length` from JS arguments instead of the buffer's real length.
- **Pass criteria:** before use, every length or offset the attacker supplies is validated against the size actually received or allocated (`claimed <= received - header`). Parsers carry an explicit end pointer or remaining-length count. Strings from input are either terminated or handled by explicit length.
- **Verify before reporting:**
  - Does an earlier layer (framing code, a protocol library) already validate the length?
  - What is the real buffer size?
  - Can the out-of-bounds bytes reach the attacker (sent back, logged, put into an error message)? If yes, this is disclosure; if not, it is a crash only.
- **Secure pattern:** `if (payload_len > received - HDR_LEN) { /* drop the message */ }`. The Heartbleed fix discards such requests silently. Keep "remaining" counters while parsing. Use `min(claimed, available)` only where the protocol allows truncation.
- **Insufficient fixes / anti-patterns:**
  - Canaries, ASLR, NX and reordering of locals have no effect on heap read overflows (Lab 6 §5).
  - Zeroing freed memory reduces what leaks but does not fix the over-read.
  - Trusting the length field because "the official client sets it correctly" [L05/s14 notes].
- **Rating hints:**
  - Unauthenticated remote read of process memory that may contain credentials, keys or session IDs: likelihood high × impact high → critical. Heartbleed shows that "only reading" can be catastrophic.
  - Over-read that can only crash the process → availability, typically medium.
- **Fix constraints (for remediation tasks):**
  - Responses to well-formed requests must stay byte-identical.
  - Follow the specification on whether to drop or return an error.
  - Regression tests with claimed length > actual, = actual, 0 and the maximum value, run under ASan.

### MEM-03 — Format string controlled by input

- **Classification:** Kingdom K1 Input Validation and Representation (`[added]` mapping: original 7PK category "Format String") · STRIDE I, T, D · CWE-134 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.2) · typically a *bug*
- **Tier:** P1 — format string, grep-able, high impact
- **Course:** Lab 6 §6 login:
  - The vulnerable call is `printf(username)`. "The only mistake done by the programmer is that `printf(username)` is used instead of `printf("%s", username)`."
  - `printf` reads one argument per format tag whether or not one was passed. In the lab this discloses all stored usernames/passwords, the saved `rbp` and the **stack canary**, a building block for defeating the protections.
  - The remote variant typically appears with `sprintf` building a string that is sent back to the client.
  - The compiler warns about non-literal format strings.
- **Applies when:** native code calls printf-style functions.
- **Look for:**
  - printf-family calls whose format argument is not a string literal: `printf(x)`, `fprintf(fp, x)`, `sprintf(buf, x)`, `snprintf(buf, n, x)`, `syslog(prio, x)`, `err/warn/errx(…, x)`, and `vprintf/vfprintf/vsnprintf(…, fmt, ap)` where `fmt` comes from a caller that passes input.
  - Logging and error wrappers that forward a format parameter but lack `__attribute__((format(printf, n, m)))`, so the compiler cannot check their callers.
  - Format strings loaded from files, translations, config or the database where others can edit them.
  - `%n` anywhere in format strings.
  - Disabled warnings: `-Wno-format-security`, `-Wno-format-nonliteral`.
- **Language hints:** C/C++ as above plus `std::printf`, `boost::format(user)`, `fmt::format(fmt::runtime(user))`/`std::vformat(user, …)` (`[added]`: these throw instead of corrupting memory → DoS) · Obj-C `NSLog(userString)`, `[NSString stringWithFormat:userString]` · Python C extensions `PyErr_Format(exc, user)`, `PyUnicode_FromFormat(user)` · cgo `C.printf` · Rust only through FFI. Managed `String.format(userFmt)` does not corrupt memory and belongs to VAL/ERR, not here.
- **Pass criteria:** every format argument is a literal or a constant that cannot come from input. Untrusted data is passed only as an argument to `%s` (or `%@`). Wrappers carry format attributes. The code builds cleanly with `-Wformat -Wformat-security`.
- **Verify before reporting:** trace whether the non-literal format can contain attacker data. A `const char *` from a fixed table or a `#define`, or translation catalogs shipped read-only and signed, are fine. Check the callers of wrapper functions.
- **Secure pattern:** `printf("%s", username)` (course fix), `syslog(LOG_INFO, "%s", msg)`, `NSLog(@"%@", s)`, or `fputs(s, stdout)` when no formatting is needed.
- **Insufficient fixes / anti-patterns:**
  - Filtering only `%n`: reads still leak memory.
  - Ad-hoc escaping of `%`.
  - Relying on FORTIFY's `%n` restriction, or on canaries (the format-string read leaks the canary itself, Lab 6 §6).
- **Rating hints:**
  - Formatted output reaches the attacker (response, error text) → stack disclosure that helps defeat canaries and ASLR: likelihood high (remote) × impact medium-high → high.
  - With `%n` writes possible in a privileged or remote process → critical.
  - Output goes only to a server log: lower likelihood, but `%s` can still crash the process (DoS).
- **Fix constraints (for remediation tasks):** output for benign input must not change. Input containing `%` will now print literally; that is intended, so mention it. Regression test: input containing conversion specifiers (`%x %s %p`) must be echoed literally.

### MEM-04 — Dangerous functions banned or replaced

- **Classification:** Kingdom K2 API Abuse [L05/s21; L03/s10] · STRIDE T, E, D · CWE-242, CWE-676, CWE-120 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*
- **Tier:** P1 — banned functions grep-able; CWE-120 new
- **Course:**
  - "Some functions or methods simply can't be used in a secure fashion and should therefore not be used at all (e.g., gets in C)" [L03/s10].
  - `gets` receives only the start of the buffer and no length [L05/s21].
  - The compiler's warning ("the 'gets' function is dangerous and should not be used") "should be a clear indication to switch to another function" [L05/s22 notes].
  - Replacements taught: `gets → fgets` or `getline` [L03/s17 notes], `strcpy → strncpy` [L05/s17; L02/s13].
  - `gets(buf)` into `char buf[1024]` [L01/s25]. `gets` is also deprecated for security reasons (K6 Deprecated code [L03/s17]).
- **Applies when:** C/C++/Obj-C code, or FFI calls into libc.
- **Look for:**
  - Any call from the dangerous-function quick reference below: `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf`/`sscanf`/`fscanf` with `%s` or `%[` and no width, `wcscpy`/`wcscat`, Win32 `lstrcpy`/`lstrcat`/`StrCpy`/`wsprintf`, `realpath(p, buf)` with a fixed buffer, `getwd`, `alloca` with a variable size, and `atoi`/`atol` on untrusted input.
  - Wrappers and macros that hide these calls (`#define COPY strcpy`).
  - Suppressed warnings: `#pragma GCC diagnostic ignored`, `-w`, `-Wno-deprecated-declarations`, `_CRT_SECURE_NO_WARNINGS`, `#pragma warning(disable: 4996)`.
- **Language hints:** C/C++/Obj-C as listed · Windows `lstrcpyA`, `wsprintfA`, `_mbscpy` · Python C extensions and cgo (`C.strcpy`, `C.sprintf`) · Rust FFI `libc::strcpy`/`libc::sprintf` inside `unsafe`.
- **Pass criteria:** `gets` is absent. The other listed functions are absent, or each occurrence is proven safe (source length bounded by a check or by a constant ≤ capacity). Their warnings are not suppressed.
- **Verify before reporting:**
  - `gets` is always a finding, whatever the context, because it cannot be used securely.
  - For the other functions, apply the MEM-01 reasoning. `strcpy(buf, "literal")` into a large enough buffer is hygiene (info), not a vulnerability.
  - Check macro and wrapper definitions.
- **Secure pattern:**
  - `fgets(buf, sizeof buf, stdin)` or `getline()`.
  - `snprintf(dst, sizeof dst, "%s", src)`, or `strlcpy`/`strlcat` where available (BSD/macOS, glibc ≥ 2.38) `[added]`.
  - `scanf("%63s", buf)` for `char buf[64]`.
  - C++ `std::string`/`std::getline`.
  - Strings that should not be truncated: reject them after a length check instead.
- **Insufficient fixes / anti-patterns:**
  - `strncpy` used as a drop-in without explicit NUL termination (MEM-06).
  - `strncat(dst, src, sizeof dst)`: the size argument must be the *remaining* space `[added]`.
  - Replacing `gets` by `fgets` with the wrong size.
  - Silencing the warning instead of replacing the call.
- **Rating hints:** rate by the overflow that results (MEM-01). `gets` on stdin or a network stream of a privileged or remote-facing program → high/critical. A dangerous call proven safe → info (hygiene).
- **Fix constraints (for remediation tasks):**
  - Keep the semantics. `fgets` keeps the `\n` that `gets` stripped, so remove it to preserve behavior.
  - Handle truncation explicitly and keep error codes.
  - Add boundary-length regression tests.

### MEM-05 — Adjacent-variable and data-only overwrites of security-relevant state

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, E · CWE-787, CWE-121, CWE-122 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*
- **Tier:** P2 — data-only overwrites need layout reasoning
- **Course:**
  - Lab 6 §4 (secretfile): overflowing `message[]` reaches the adjacent `char *file` pointer, so the server opens a different file. No code injection or control-flow hijack is needed.
  - The canary does not detect this when the pointer sits between the buffer and the canary. gcc's reordering of locals under `-fstack-protector-all` breaks the lab exploit only "incidentally" and is not a fix (Lab 6 §4.2).
  - Exam Q2a/b: overflowing `entered[16]` overwrites the adjacent `correct[16]`, so `memcmp(entered, correct, 15)` succeeds without knowing the password, and "stack canaries do not prevent this exploit".
  - This is one of the cases where the protections help "not at all" [L05/s20].
- **Applies when:** an input-fed buffer shares a stack frame, struct, object or global section with data that drives a security decision.
- **Look for:**
  - A buffer followed by a security-relevant field in a struct, class, stack frame or `.data`/`.bss`. Such fields include function pointers, callbacks, vtable pointers, file/path pointers, lengths and counts, `is_admin`/`authenticated`/`uid`/`role` flags, permission masks, and expected-password or token buffers.
  - Password or PIN check functions that copy input into a local buffer declared next to the reference secret (the exam pattern), especially when they compare with `memcmp` over a fixed length.
  - Arrays inside structs (`struct user { char name[32]; int role; }`). The compiler cannot reorder struct members, and no canary sits between them.
  - Global/static buffers declared next to configuration variables.
- **Language hints:** C/C++ structs and classes (a vptr or members after a `char[]` member), Obj-C ivars · Rust `#[repr(C)]` structs written through raw pointers · cgo/JNI structs shared with C code.
- **Pass criteria:** every write into such a buffer is bounds-checked (MEM-01). Security decisions do not read memory that an input-fed buffer can reach. Reference secrets are not kept in plaintext buffers next to input buffers; compare hashes instead (RACE-08 for constant-time comparison).
- **Verify before reporting:** confirm the overflow path exists (MEM-01) and that the adjacent field is used for a security decision after the write. For structs, confirm the member order. For locals, note that order is up to the compiler [L05/s7 notes], so report the overflow even when this compiler's layout happens to protect the variable.
- **Secure pattern:** fix the bound (MEM-01). As defense in depth, keep security state away from input buffers, put reference data in `const`/read-only memory, and compute decisions only from validated values.
- **Insufficient fixes / anti-patterns:**
  - Relying on compiler reordering of locals or on `-fstack-protector-all` (Lab 6 §4.2; Exam Q2b).
  - Relying on ASLR/NX, which are irrelevant here: neither addresses nor code execution are needed.
  - Inserting padding members.
- **Rating hints:** authentication or authorization bypass, or redirecting file access, with attacker-controlled input → likelihood by reachability × impact high. Do not downgrade because canaries are on.
- **Fix constraints (for remediation tasks):** do not change struct layouts that are part of an ABI, file format or wire format; fix the bound instead. Regression test: assert that the adjacent field is unchanged after oversized input.

### MEM-06 — Off-by-one errors and NUL termination

- **Classification:** Kingdom K1 Input Validation and Representation (`[added]` mapping: original 7PK "String Termination Error") · STRIDE T, I, D · CWE-193, CWE-170 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*
- **Tier:** P2 — off-by-one needs careful arithmetic review
- **Course:**
  - Lab 6 §3, taught implicitly: entering exactly 12 characters into `char buff[12]` with `strcpy` still overflows by one. The appended `0x00` overwrites the first byte of the saved `rbp`, which later crashes the caller.
  - The same reason explains why gcc sets the least significant byte of the canary to `0x00`.
  - The `strncpy` termination caveat is `[added]`; the course pairs `strcpy → strncpy` [L05/s17] without mentioning it.
- **Applies when:** native code handles C strings or fixed-length buffers.
- **Look for:**
  - Buffers sized for N characters that receive N characters plus a terminator (`char name[MAX_NAME]` where `MAX_NAME` is the maximum input length); `malloc(strlen(s))` without `+ 1`.
  - Loops `for (i = 0; i <= n; i++) buf[i] = …`; `buf[sizeof buf] = '\0'`; `buf[len] = '\0'` where `len` can equal `sizeof buf`.
  - `n = read(fd, buf, sizeof buf); buf[n] = '\0';` (`n` may be `sizeof buf`, or `-1`).
  - `strncpy(dst, src, sizeof dst)` with no `dst[sizeof dst - 1] = '\0'`; `strncat` with the total size instead of the remaining space.
  - Data from `recv`/`fread`/`memcpy` used as a C string without termination (over-read, MEM-02).
- **Language hints:** C/C++/Obj-C as above; Windows `_snprintf`/`_snwprintf` do not terminate on truncation `[added]`; `wcsncpy` · Rust `CStr::from_ptr` on unterminated buffers · Python C extensions `PyBytes_AsString` (embedded NULs: use `PyBytes_AsStringAndSize`) · cgo `C.GoString` on unterminated memory.
- **Pass criteria:** every string buffer reserves space for the terminator. Every bounded copy is terminated explicitly or uses an API that always terminates (`snprintf`, `strlcpy`, `fgets`). Read-then-terminate code reads at most `sizeof buf - 1` bytes and checks for `-1`.
- **Verify before reporting:** do not flag APIs that terminate by definition. Look for an explicit termination right after the copy. Check whether the buffer is ever used as a string at all; binary buffers do not need a NUL.
- **Secure pattern:** `n = recv(fd, buf, sizeof buf - 1, 0); if (n < 0) { /* error */ } buf[n] = '\0';` · `strncpy(d, s, sizeof d - 1); d[sizeof d - 1] = '\0';` or `snprintf(d, sizeof d, "%s", s)`.
- **Insufficient fixes / anti-patterns:** dismissing it as "only one byte". A single NUL overwrite corrupts a saved frame pointer or heap metadata (Lab 6 §3). `strncpy` without termination is also insufficient.
- **Rating hints:** usually medium (crash, corrupted adjacent byte). Higher if the adjacent data is security-relevant (MEM-05), or if a network service corrupts heap metadata with it.
- **Fix constraints (for remediation tasks):** the maximum accepted length must not silently shrink by one for formats that require exactly N characters; enlarge the buffer instead. Boundary tests at N-1, N and N+1.

### MEM-07 — Integer overflow, truncation and signedness in size calculations `[added]`

- **Classification:** Kingdom K1 Input Validation and Representation (`[added]` mapping: original 7PK "Integer Overflow") · STRIDE T, E, D · CWE-190, CWE-191, CWE-195, CWE-197, CWE-680, CWE-789 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.3) · typically a *bug*
- **Tier:** P2 — integer overflow, now on the cusp (#30)
- **Course:** not taught (the course material explicitly excludes integer overflow, underflow, truncation and signedness). It is included because it is the most common way to defeat a bounds check that looks correct, and the course rule "check before every memcpy" [L05/s17] depends on the check itself being correct. Mention this provenance in findings.
- **Applies when:** native code computes allocation sizes, offsets or lengths from input.
- **Look for:**
  - Allocation sizes from multiplication or addition of values derived from input: `malloc(n * size)`, `malloc(len + HDR)`, `new T[n]`, `realloc(p, count * sizeof *p)`, all without an overflow check.
  - Signed lengths: an `int len` from input checked with `if (len > MAX)` lets negative values pass, which then convert to a huge `size_t` in `memcpy`. Also `char`/`short` length fields, and `ssize_t` results (`-1`) used as sizes.
  - Truncation: `size_t` assigned to `int`/`unsigned short`/`uint32_t`, or `strlen()` stored in an `int` (64→32-bit on LP64).
  - Subtraction underflow: `len - HDR_LEN` without `len >= HDR_LEN`; `remaining = total - used` where `used` can exceed `total`.
  - Checks that overflow themselves: `if (pos + count > cap)` where `pos + count` wraps; `if (p + len > end)` (pointer overflow is UB and the compiler may delete the check); `if (a + b < a)` on signed ints (UB).
  - `alloca(n)` or a VLA `char buf[n]` with an input-controlled `n` (stack exhaustion, stack clash).
  - Division or modulo by an input-derived value without a zero check (`total / count`, `len % blocks`; CWE-369, A10:2025): `SIGFPE` kills the process. `INT_MIN / -1` overflows as well `[added]`.
- **Language hints:** C/C++ `__builtin_mul_overflow`/`__builtin_add_overflow`, C23 `ckd_add/ckd_mul`, `calloc`, `reallocarray` · Rust: release builds wrap silently and `as` truncates; use `checked_*`, `try_from` (critical in `unsafe` size math) · Go: wraps silently, `int32(len)` truncates before `make`; bounds checks turn this into a panic (DoS), not corruption · C#: `checked { }` · JNI: `jsize` is a 32-bit signed int, while native code uses `size_t`.
- **Pass criteria:** size arithmetic on untrusted values uses checked operations, or ranges validated beforehand (upper bound well below the type's maximum, lower bound ≥ 0). This happens before both allocation and copy. Lengths are unsigned `size_t`, and narrowing conversions are checked explicitly. Divisors from input are checked for zero (and for `-1` with a signed minimum dividend) `[added]`.
- **Verify before reporting:**
  - Does the protocol field width bound the value? A 16-bit length cannot overflow 32-bit arithmetic.
  - Look for earlier validation.
  - The target platform (32- vs 64-bit) can change the verdict.
- **Secure pattern:** `if (n > SIZE_MAX / sizeof *p) { /* reject */ } p = malloc(n * sizeof *p);` or `calloc(n, sizeof *p)` / `reallocarray(p, n, sizeof *p)`. Check `len >= HDR_LEN` before `len - HDR_LEN`. Write `pos + count > cap` as `count > cap - pos` while maintaining the invariant `pos <= cap`.
- **Insufficient fixes / anti-patterns:** checking only the upper bound of a signed value; casting to unsigned after the check; overflow checks that rely on undefined behavior; relying on `-ftrapv` alone.
- **Rating hints:** overflow → undersized allocation → copy is the same as a heap write overflow (MEM-01): high/critical if remote. Overflow leading to a huge allocation or a panic → DoS, medium.
- **Fix constraints (for remediation tasks):** keep the accepted ranges for valid input and stay portable across 32- and 64-bit. Unit tests with `0`, `-1`, `INT_MAX`, `SIZE_MAX` and `UINT16_MAX`; a UBSan test build (`-fsanitize=undefined,integer` with clang).

### MEM-08 — Use-after-free, double free and dangling pointers `[added]`

- **Classification:** Kingdom K6 Code Quality (`[added]` mapping: original 7PK "Use After Free", "Double Free") · STRIDE T, E, D · CWE-416, CWE-415, CWE-825, CWE-562, CWE-590 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*
- **Tier:** P2 — KEV #2, but needs lifetime tracing
- **Course:** not taught (the course material explicitly excludes use-after-free and double free). The course anchor is K6 "carelessness: allocating resources without thinking about their release" [L03/s16].
- **Applies when:** native code manages memory or object lifetimes by hand (C, C++ raw pointers, Obj-C MRC/CF, `unsafe` Rust, reference counting in C extensions).
- **Look for:**
  - A pointer used after `free`/`delete`/`close`/`release` on some path, especially error paths (`free(p); goto err; … err: free(p);`).
  - Callbacks or observers that fire after the object is destroyed.
  - Pointers or iterators into containers that reallocate (`&v[0]` held across `push_back`; erasing inside a range loop).
  - Freed pointers that remain reachable without being set to NULL (struct members, globals, caches).
  - Returning addresses of stack locals (`return buf;` for `char buf[64]`), and `string_view`/`c_str()` of temporaries.
  - Unclear ownership: both caller and callee free; memory freed with the wrong allocator (`delete` on `malloc` memory, freeing across DLL/FFI boundaries).
  - Reference counting errors: `Py_DECREF` before the last use of a borrowed reference, Obj-C `release` too early, COM `Release`.
  - Concurrent frees without synchronization (root cause belongs to RACE; record the memory effect here).
- **Language hints:** C `free(p); … p->field` · C++ raw `new`/`delete`, double `delete`, misuse of `unique_ptr::release()`/`get()`, `shared_ptr` created twice from the same raw pointer · Obj-C `assign`/`__unsafe_unretained` references to objects · Rust `unsafe` `Box::from_raw` twice, `ptr::read` followed by drop, lifetimes extended through raw pointers · Python C extensions using borrowed references after the owner is released · JNI local references used after `DeleteLocalRef`, `GetPrimitiveArrayCritical` pointers used after release · cgo C code keeping Go pointers (violates the cgo pointer-passing rules).
- **Pass criteria:** single, clear ownership (RAII/smart pointers in C++, `Box`/`Drop` in Rust, one cleanup path in C). No use after free on any path, including error paths. Pointers are nulled after free where they stay reachable. No stack addresses escape.
- **Verify before reporting:** is the pointer reassigned before any use? Is the path reachable with attacker-influenced input or ordering? Read any sanitizer or analyzer results the project ships.
- **Secure pattern:** C++ `std::unique_ptr`/containers/`std::string`; C single `goto cleanup` path with `free(p); p = NULL;`; Rust safe ownership types instead of raw pointers.
- **Insufficient fixes / anti-patterns:** nulling only one of several aliases; "it works in tests" (a UAF is often silent without ASan); adding a `free` without settling ownership (creates a double free).
- **Rating hints:** UAF or double free on an input-driven path of a network service → high/critical (often exploitable for code execution `[added]`). On a rare internal error path of a local tool → medium/low.
- **Fix constraints (for remediation tasks):** no behavior change, and removing frees must not introduce leaks (MEM-11). Regression test that drives the error path, run in a test build with `-fsanitize=address`.

### MEM-09 — Uninitialized memory: use and disclosure

- **Classification:** Kingdom K6 Code Quality [L03/s17 notes] · STRIDE I, T, D · CWE-457, CWE-908, CWE-909, CWE-200 · OWASP ASVS 5.0 V1.4 (4.0 V5.4.1) · typically a *bug*
- **Tier:** P2 — uninitialised use needs path analysis
- **Course:**
  - Using a variable before initialization "may result in unpredictable behavior, which may have security consequences". Compilers often warn, "but warnings are easily ignored (which you **never should do**, warnings nearly always make sense!)" [L03/s17 notes].
  - K6 carelessness includes "using objects or variables without ensuring they are initialized" [L03/s16].
  - Lab 6 §5 shows that freed heap memory keeps earlier users' data, which is why stale memory matters.
  - Fail Securely: security flags start in the deny state [L06/s12].
- **Applies when:** native code declares locals or structs, or allocates buffers that are later read or sent out.
- **Look for:**
  - Locals and structs declared without an initializer and read on some path, especially security flags: `int authorized; if (check()) authorized = 1; if (authorized) …`.
  - Structs or buffers written to the network, a file, the user or another process with padding or an unused tail: `send(fd, &s, sizeof s, 0)`, or `write(fd, buf, sizeof buf)` when only part of `buf` was filled.
  - `malloc`/`realloc` memory (not zeroed) partially filled and then sent; `PyBytes_FromStringAndSize(NULL, n)` not fully filled.
  - Output parameters left unset on error paths and then used by the caller.
- **Language hints:** C/C++ `-Wuninitialized -Wmaybe-uninitialized`, MSan/Valgrind for tests `[added]`, `-ftrivial-auto-var-init=zero` as hardening `[added]` · Rust `MaybeUninit::assume_init`, `Vec::set_len`, deprecated `mem::uninitialized` · Node addons/`Buffer.allocUnsafe(n)` sent without being fully written · Go cgo `C.malloc` buffers · Python ctypes `create_string_buffer` is zeroed (fine).
- **Pass criteria:** security-relevant variables start in the safe/deny state. Buffers and structs sent outside are fully initialized (`= {0}`, `memset`, `calloc`), or only the filled length is sent. The build reports no uninitialized warnings.
- **Verify before reporting:** check definite assignment on all paths, and whether the uninitialized bytes can reach the attacker or influence a security decision.
- **Secure pattern:** `int authorized = 0;`, `struct msg m = {0};` before filling it; `send(fd, buf, filled_len, 0)`; `calloc`.
- **Insufficient fixes / anti-patterns:** relying on behavior seen in debug builds (zero-filled at `-O0` or by debug allocators): release builds differ.
- **Rating hints:** stack or heap contents disclosed to a remote client → medium/high, depending on what may be there (keys, passwords, pointers that defeat ASLR). Uninitialized authorization flag → high.
- **Fix constraints (for remediation tasks):** keep the wire format; initialization costs are negligible. Test under MSan or Valgrind, or assert that padding bytes are zero.

### MEM-10 — Unchecked return values and NULL dereference

- **Classification:** Kingdom K2 API Abuse for the unchecked return value [L03/s10]; Kingdom K6 Code Quality for the resulting null dereference [L03/s17 notes] · STRIDE D, T, E · CWE-252, CWE-690, CWE-476, CWE-273 · typically a *bug*
- **Tier:** P2 — CWE-476 rose to #13; needs tracing
- **Course:**
  - "Ignoring the return value of a function means that unexpected situations will be overlooked during runtime." The typical result is a null reference and a crash, i.e. availability problems [L03/s10].
  - A null dereference is "often a consecutive fault" of an unchecked return value [L03/s17 notes].
  - Lab 2: in a single-threaded server, one crash is a full DoS.
  - Fail Securely: an error must not leave the program in a more privileged state [L06/s12].
- **Applies when:** native code calls functions that can fail.
- **Look for:**
  - `malloc/calloc/realloc/strdup` or `new (std::nothrow)` results used without a NULL check. `p = realloc(p, n)` loses the old pointer and leaks it when the call fails.
  - `read/recv/fread/write/send` results ignored, or not checked for `-1` and short counts. Partial reads treated as complete; `-1` used as a length (MEM-07).
  - `snprintf`/`strlcpy` results ignored where truncation changes meaning (paths, commands, URLs, keys).
  - `off += snprintf(buf + off, sizeof buf - off, …)` without clamping: after truncation `off` exceeds the buffer and the next call writes out of bounds.
  - Unchecked privilege and sandbox calls: `setuid`, `setgid`, `setgroups`, `seteuid`, `chroot`, `chdir("/")` after `chroot`, `prctl`. The program then continues with privileges (CWE-273).
  - Unchecked crypto/TLS results: `RAND_bytes`, `EVP_*`, `SSL_get_verify_result`, `X509_verify_cert`. Mind that some return 1/0/-1.
  - NULL from `fopen`, `opendir`, `getenv`, `strchr`, `strtok` or lookup functions dereferenced.
- **Language hints:** C/C++ `-Wunused-result`, `__attribute__((warn_unused_result))`, `[[nodiscard]]`; `assert()` disappears with `NDEBUG` · Obj-C ignored `NSError **` · Rust `let _ = unsafe { ffi_call() };` · cgo ignored `errno` (`r, err := C.f()`) · JNI `FindClass`/`GetMethodID`/`NewStringUTF` returning NULL with an exception pending (`ExceptionCheck`) · Python C extensions not propagating `NULL` from `PyArg_ParseTuple`/`Py*_New`.
- **Pass criteria:** every call that can fail is checked, and failure is handled safely (deny, abort or propagate). This matters most for allocation, I/O byte counts, privilege drops and crypto.
- **Verify before reporting:** wrappers that abort on failure (e.g. `xmalloc`) are fine. Can the attacker cause the failure? Short reads and connection resets are attacker-controlled on sockets, and memory pressure can be induced.
- **Secure pattern:** `if ((p = malloc(n)) == NULL) return ERR_NOMEM;` · loop until the full length is read or an error occurs · `if (setgroups(0, NULL) != 0 || setgid(gid) != 0 || setuid(uid) != 0) abort();` · `int r = snprintf(buf, sizeof buf, …); if (r < 0 || (size_t)r >= sizeof buf) { /* reject */ }`.
- **Insufficient fixes / anti-patterns:** `assert()` as the only check; logging and continuing (fail-open [L06/s12]); checking only for `-1` and ignoring short counts.
- **Rating hints:**
  - NULL dereference crash on remote input → availability, medium. Higher for single-process services or critical availability [Lab 2].
  - Unchecked privilege drop → high.
  - Truncation that changes a path or command → rate by the sink.
- **Fix constraints (for remediation tasks):** the success path must not change; use consistent error codes. Tests that simulate failures: fault injection, allocation failure hooks, short reads via `socketpair`.

### MEM-11 — Memory leaks, unbounded allocation and unreleased resources (availability)

- **Classification:** Kingdom K6 Code Quality for leaks not tied to input size [L03/s17]; Kingdom K1 Input Validation and Representation when exhaustion comes from unlimited received data [Lab 2] · STRIDE D · CWE-401, CWE-772, CWE-775, CWE-400, CWE-770, CWE-789 · typically a *bug*
- **Tier:** P2 — leaks and unbounded allocation (CWE-770)
- **Course:**
  - Memory that is allocated but never freed causes exhaustion and eventually termination: availability [L03/s17]. Explicit: `malloc` without `free`. Implicit: filling a buffer until memory is used up.
  - Unreleased "file handlers, sockets,…" exhaust system resources [L03/s17].
  - Lab 2: reading a network line without a maximum length leads to memory exhaustion. Raising the memory limit is explicitly a poor fix: it "only moves the limit".
  - The protections themselves terminate the program, which is an availability cost [L05/s20].
- **Applies when:** native code runs as a long-lived process (daemon, server, plugin, library used by one) or handles untrusted input sizes.
- **Look for:**
  - `malloc/strdup/new/fopen/open/socket/accept/opendir/mmap/dlopen/SSL_new` without a release on every path, especially early error returns and per-request or per-connection code.
  - Leaks on error paths that malformed input can trigger (a remote, repeatable DoS).
  - Buffers that grow with input and have no maximum (`realloc` doubling until the delimiter arrives, reading a whole message whose length the attacker declares).
  - File descriptors inherited by child processes (no `O_CLOEXEC`/`FD_CLOEXEC`) `[added]`.
  - Native handles held by managed wrappers without close/dispose: JNI global references never deleted, Node `napi_ref` never released, `GlobalAlloc`.
- **Language hints:** C `goto cleanup` · C++ RAII (`unique_ptr` with custom deleter, `std::fstream`) · Obj-C CF objects need `CFRelease` even under ARC · Rust `mem::forget`, `Box::leak`, `ManuallyDrop` in FFI code · JNI `NewGlobalRef` without `DeleteGlobalRef`, local references created in loops (`DeleteLocalRef`/`PushLocalFrame`) · Python C extensions missing `Py_DECREF` · cgo `C.CString` without `C.free` · Node `napi_create_reference` without `napi_delete_reference`.
- **Pass criteria:** every acquire has a release on all paths (RAII or a single cleanup path). Per-request paths do not leak. Allocations driven by input have an upper bound that is enforced before allocating.
- **Verify before reporting:** in one-shot CLI tools that exit right away, leaks are not a security issue (info at most). Assess whether the attacker can reach the leaking path, and how often.
- **Secure pattern:** RAII or `goto out` cleanup; a maximum message or line length enforced while reading (the bounded reader from Lab 2); connection and request limits.
- **Insufficient fixes / anti-patterns:** raising memory limits (Lab 2: "only moves the limit"); periodic restarts; relying on process exit in a daemon.
- **Rating hints:** remotely triggerable leak or unbounded allocation in a server → availability, medium. High if one request consumes a lot or availability is a top goal. Local tool → info/low.
- **Fix constraints (for remediation tasks):** do not free memory still owned elsewhere (MEM-08), so check the documented ownership. Choose a maximum size that is above legitimate inputs. Loop test with LeakSanitizer or Valgrind in a test build.

### MEM-12 — Clearing secrets from memory (insecure compiler optimization)

- **Classification:** Kingdom K* Environment — insecure compiler optimization [L03/s19] · STRIDE I · CWE-14, CWE-226, CWE-244 · typically a *bug*
- **Tier:** P3 — secret wiping, defence in depth
- **Course:**
  - "The developer overwrites sensitive data in memory, but the compiler removes this write operation to optimize the code" [L03/s19] (vulncat `desc.semantic.cpp.insecure_compiler_optimization`).
  - Lab 6 §5 shows why secrets should not linger: Heartbleed returned freed memory that still held earlier requests' credentials.
- **Applies when:** native code handles keys, passwords, tokens or other secrets in memory.
- **Look for:**
  - `memset(buf, 0, n)`, `bzero` or zeroing loops on key/password/token buffers right before `free`, return or the end of the scope. These dead stores are removed at `-O2`.
  - Secrets never cleared: private keys, session keys, passwords in long-lived buffers, temporary copies, `std::string` (reallocations leave copies behind).
  - Core dumps of processes holding keys, or swapping of key memory (`mlock`, `MADV_DONTDUMP`, `prctl(PR_SET_DUMPABLE, 0)`) `[added]`.
- **Language hints:** C `explicit_bzero` (glibc ≥ 2.25, BSD), `memset_s` (C11 Annex K), `SecureZeroMemory`/`RtlSecureZeroMemory` (Windows), `OPENSSL_cleanse`, `sodium_memzero` · C++ avoid `std::string` for secrets, use a wiping allocator or a container that wipes · Rust `zeroize` crate · Go has no reliable wipe because the runtime may copy `[added]` · Java/Python/JS: immutable strings cannot be wiped; keep lifetime short (`char[]` plus `Arrays.fill` in Java is best effort) `[added]`.
- **Pass criteria:** secrets are wiped with a function the compiler cannot elide, after use and before `free` or scope exit. Copies are kept to a minimum.
- **Verify before reporting:** does the buffer really hold a secret? If it is read after the `memset`, the store is not dead. This is defense in depth: exploiting it needs a second bug such as a memory disclosure (MEM-02) or core-dump access.
- **Secure pattern:** `explicit_bzero(key, sizeof key); free(key);`. Use a project-wide `secure_wipe()` wrapper that maps to the platform's non-elidable function.
- **Insufficient fixes / anti-patterns:** a plain `memset` right before `free`; turning off optimization for the whole file; `volatile` tricks that only some compilers honor `[added]`.
- **Rating hints:** usually low (impact medium, likelihood low without a second bug). Raise it to medium for crypto or authentication components, or when a read overflow exists in the same process.
- **Fix constraints (for remediation tasks):** provide a fallback for platforms that lack the function. No functional change. Optional check: inspect the disassembly or test that the store remains at `-O2`.

### MEM-13 — Native interop and `unsafe` boundaries

- **Classification:** Kingdom K1 Input Validation and Representation (`[added]` mapping: original 7PK "Unsafe JNI") · STRIDE T, E, I, D · CWE-111, CWE-119, CWE-695 · OWASP ASVS 5.0 V1.4 (4.0 V5.4) · a *bug*, or a *flaw* when the design passes untrusted data into native code with no validation layer at all
- **Tier:** P2 — FFI/unsafe boundaries need careful review
- **Course:** Java/.NET bounds checks prevent overflows in application code, "but the underlying VM, usually written in C/C++, can itself contain exploitable overflows" ("this has happened") [L05/s10 + notes], so keep runtimes and native libraries patched. `[added]`: JNI and other native code inside managed applications bring the C risks back.
- **Applies when:** a managed or memory-safe language calls native code, or Rust/Go/C# contains `unsafe` code.
- **Look for:**
  - Untrusted lengths, indices or strings passed into native functions without validation on the managed side and again on the native side (`native` methods, `[DllImport]`/`LibraryImport`, ctypes/cffi calls, cgo exports, N-API functions).
  - Rust `unsafe`: raw pointer dereference, `slice::from_raw_parts(_mut)`, `get_unchecked`, `set_len`, `transmute`, `static mut`, `unsafe impl Send/Sync`, `extern "C"`. Flag blocks without a `// SAFETY:` justification, and blocks whose invariant depends on external input.
  - JNI:
    - `GetStringUTFChars`/`GetByteArrayElements` results not NULL-checked or not released;
    - the native code ignores `GetArrayLength` and copies into a fixed buffer;
    - pending exceptions not checked;
    - `GetPrimitiveArrayCritical` pointers used after release.
  - cgo:
    - Go pointers kept by C;
    - `C.CString` never freed;
    - `C.GoBytes(p, n)`/`unsafe.Slice(p, n)` with an unchecked `n`;
    - `unsafe.Pointer` arithmetic.
  - Python:
    - ctypes calls without `argtypes`/`restype` (pointers and sizes truncated to C `int`) `[added]`;
    - `ctypes.memmove`/`string_at`/`cast`;
    - C extensions whose `PyArg_ParseTuple` format does not match the C variable types;
    - `Py_buffer` lengths ignored.
  - Node: N-API/NAN addons that trust JS-provided lengths or indices over the real `Buffer` length; `ffi-napi` calls.
  - C#: `unsafe`/`fixed`, `stackalloc` with a size from input, `Marshal.Copy`/`PtrToStructure` with unchecked sizes, raw `IntPtr` instead of `SafeHandle`.
  - Native third-party parsers (image, video, font, XML, compression) fed untrusted input. Note the exposure here and pass the library versions to CFG.
- **Language hints:** Java `native` + `JNIEXPORT … Java_pkg_Class_method` · Rust `unsafe`, `extern "C"`, `#[no_mangle]` · Go `import "C"`, `unsafe` · Python `ctypes.CDLL`, `cffi.FFI`, `.pyx`, `PyArg_ParseTuple` · Node `binding.gyp`, `napi_*`, `Nan::` · C# `unsafe`, `[DllImport]`, `Marshal.*` · Obj-C/Swift bridging with `UnsafeMutablePointer` `[added]`.
- **Pass criteria:** the native side validates every size, index and type at each boundary. `unsafe` code is minimal and encapsulated behind safe APIs with documented invariants. Native resources are released. MEM-01 to MEM-12 hold for the first-party native code.
- **Verify before reporting:** is the input that reaches native code attacker-controlled? Does a safe wrapper already validate it? Is the native component first-party (audit it with MEM-01 to MEM-12) or third-party (pass it to CFG)?
- **Secure pattern:** validate in the managed layer and check again in the native layer. Use safe abstractions (`&[u8]`/`Vec` in Rust, `GetByteArrayRegion` with a length check, `SafeHandle`, the length from `napi_get_buffer_info`). Keep the `unsafe` surface small.
- **Insufficient fixes / anti-patterns:**
  - Treating the project as memory-safe ("it's Java/Python/Rust") although it ships native code.
  - Validating only on the managed side when the native function is also exported or called elsewhere.
- **Rating hints:** rate by the memory bug that results. A native crash inside a managed server kills the whole process (no exception to catch), which raises the availability impact.
- **Fix constraints (for remediation tasks):** keep JNI signatures, exported symbol names, calling conventions and the ABI. Tests from the managed side with boundary sizes, against a native test build with ASan.

### MEM-14 — Compiler, linker and OS hardening enabled (defense in depth)

- **Classification:** Kingdom K* Environment · STRIDE E, T · CWE-693 (`[added]` mapping) · OWASP ASVS 4.0 V14.1.2 (no ASVS 5.0 equivalent; OpenSSF Compiler Options Hardening Guide `[added]`) · a configuration weakness, not a vulnerability by itself. Usually a *flaw* in the build design, or a *bug* if one target misses flags that the others set.
- **Tier:** P3 — hardening flags, defence in depth
- **Course:**
  - Security control "Turn on compiler and OS security features (stack canaries, ASLR)" [L02/s13].
  - Flags taught: `-fstack-protector` [L05/s17 notes], `-fstack-protector-all` (protects all functions; Lab 6), `-fno-stack-protector` to disable [L05/s23], and `-D_FORTIFY_SOURCE=2`, which checks only "when the compiler can determine the buffer size" [L05/s17].
  - OS protections: NX/DEP (Linux since 2.6.7) and ASLR (Linux since 2004), which needs a **PIE** [L05/s19 + notes].
  - The canary is random per program start, has `0x00` as its low byte, and makes gcc reorder locals (Lab 6 §3-4).
  - "Never blindly assume that available security features are activated per default": the lab's Debian-based VM disables canaries by default while Ubuntu enables them [Lab 6 §3].
  - The five reasons the problem is not solved [L05/s20] are listed in the quick reference below.
- **Applies when:** the repository builds native binaries or libraries.
- **Look for:**
  - Flags that disable protection in build files, CI, Dockerfiles or packaging: `-fno-stack-protector`, `-z execstack`, `-no-pie`/`-fno-pie`, `-U_FORTIFY_SOURCE` or `-D_FORTIFY_SOURCE=0`, `-Wl,-z,norelro`, `-w`, `-Wno-format-security`.
  - Scripts that turn off ASLR: `echo 0 > /proc/sys/kernel/randomize_va_space`, `setarch -R`, `personality(ADDR_NO_RANDOMIZE)`.
  - Release builds at `-O0` (FORTIFY only works with optimization) `[added]`.
  - `CFLAGS=` that overwrites the distribution's default flags instead of appending to them `[added]`.
  - Release configurations that lack the flags in the hardening table below.
  - MSVC without `/GS`, `/DYNAMICBASE`, `/NXCOMPAT`, `/guard:cf`; Xcode projects with the stack protector or PIE turned off `[added]`.
  - Targets without these features (microcontrollers, some embedded/IoT, legacy mobile) [L05/s20 reason 5]. Note this: correct code is then the only protection.
- **Language hints:** GCC/Clang flags in the hardening table · CMake `CMAKE_POSITION_INDEPENDENT_CODE ON`, `check_pie_supported()`, `target_compile_options` · Meson `b_pie=true`, `b_staticpic` · autotools `--enable-hardening`-style options · Rust: PIE/NX/RELRO are on by default for mainstream targets; `overflow-checks = true` in `[profile.release]` is optional hardening `[added]` · Go `-buildmode=pie` `[added]`, cgo takes `CGO_CFLAGS`/`CGO_LDFLAGS` · Python/Node extensions inherit the interpreter's flags, so check `extra_compile_args` in `setup.py` and `cflags` in `binding.gyp` for flags that disable protection.
- **Pass criteria:** release builds enable a stack protector (strong or all), `_FORTIFY_SOURCE=2` or `=3` together with optimization, PIE, NX (no executable stack) and full RELRO, and treat format-security warnings as errors. Nothing in the repository disables them. The protections come from the repository's build files, not from undocumented machine defaults. ASVS 5.0 dropped the 4.0 requirement V14.1.2; use the OpenSSF Compiler Options Hardening Guide for C and C++ as the current reference set of flags `[added]`.
- **Verify before reporting:** if the flags are missing but the documented toolchain or distribution enables them by default (Ubuntu gcc, for example), mark `partial` with evidence instead of `fail`. Check that the repository actually controls the release build.
- **Secure pattern:** add the flags centrally (`CFLAGS += …`, CMake `target_compile_options`/`target_link_options`, a hardening preset) and keep them in all release targets.
- **Insufficient fixes / anti-patterns:**
  - Treating hardening as the fix for MEM-01 to MEM-07 [L05/s20].
  - Hardening only debug builds.
  - Assuming the defaults are on [Lab 6 §3].
- **Rating hints:**
  - Missing hardening alone: low or medium (likelihood depends on other bugs; impact is an increase in exploitability).
  - When a memory bug is confirmed, name the missing protections in that finding as an exploitability factor, but rate the bug on its own merits [L05/s20].
- **Fix constraints (for remediation tasks):**
  - Expect small performance costs (`-fstack-protector-all` costs more than `-strong`).
  - FORTIFY or canaries may now abort on overflows that used to be silent: run the full test suite, and treat each abort as a real bug to fix, not a reason to remove the flag.
  - Shared libraries need `-fPIC`. Do not break the ABI.

### MEM-15 — Least privilege for native code that handles untrusted input

- **Classification:** Kingdom K3 Security Features (`[added]` mapping: original 7PK "Least Privilege Violation"; course principle #4 Least Privilege [L06]) · STRIDE E · CWE-250, CWE-273 · typically a *flaw* (design or deployment)
- **Tier:** P3 — sandboxing native code, defence in depth
- **Course:**
  - Injected code "is run with the privileges of the exploited program", so programs should run with minimal privileges [L05/s16].
  - Do not run setuid root if it can be avoided; if you really must, "think especially hard about security" [L05/s31].
  - Exam Q2d: a non-setuid binary runs with the invoking user's privileges, which limits the impact.
  - L06 Postfix: only the small master daemon runs as root.
  - Lab 2: "removing capability ≠ removing vulnerability". Least privilege limits the damage, and the code still has to be fixed.
- **Applies when:** native programs or services run with elevated privileges (setuid/setgid, root daemons, file capabilities, privileged containers) and process data that others control.
- **Look for:**
  - setuid/setgid installation (`chmod u+s`, `install -m 4755`, `%attr(4755, …)` in spec files), `setcap`, systemd units with `User=root` or no `User=`, Dockerfiles without `USER`, `--privileged` containers.
  - Network or file parsers that run in the privileged process instead of a separate low-privilege worker.
  - Missing privilege drop after acquiring the privileged resource (binding port < 1024, opening a device). A drop in the wrong order (`setuid` before `setgid`/`setgroups` keeps group privileges) or a drop that is not checked (MEM-10).
  - setuid programs that trust the environment (`PATH`, `IFS`, `LD_*`, locale) or call `system()`/`popen()` (pass the injection part to INJ).
- **Language hints:** C `setgroups(0, NULL); setgid(gid); setuid(uid);` each checked, then confirm with `getuid()`/`geteuid()` · `prctl(PR_SET_NO_NEW_PRIVS, 1)`, seccomp, `pledge`/`unveil`, capabilities (`cap_set_proc`) · systemd `User=`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=` · container `USER`, read-only root FS.
- **Pass criteria:** components that parse untrusted input run with the minimum privileges they need. Privileged code is minimal and separated from them. Privilege drops are in the right order, checked, and permanent.
- **Verify before reporting:** does the program really need the privilege? Check the deployment documentation, and whether the privilege is dropped right after start-up.
- **Secure pattern:** privilege separation (a small privileged helper and an unprivileged worker); drop privileges immediately after acquiring the resource; sandboxing.
- **Insufficient fixes / anti-patterns:** dropping privileges *instead of* fixing a memory bug [Lab 2]; `chroot` alone `[added]`; temporary `seteuid` that the exploited code can simply undo.
- **Rating hints:** medium on its own. It multiplies impact: every memory bug in MEM-01 to MEM-09 in the same process becomes high/critical when the process runs as root.
- **Fix constraints (for remediation tasks):** keep the functions that need privilege (port binding, device access). Test start-up, the privilege drop (assert the effective uid/gid afterwards) and normal operation on the target OS.

### MEM-16 — Warnings, static analysis, sanitizers and fuzzing in the build and test process

- **Classification:** Kingdom K6 Code Quality (process) · STRIDE n/a · CWE-710 (`[added]` mapping; no direct weakness) · typically a *flaw* (a missing SDL activity)
- **Tier:** P3 — process maturity, no direct vulnerability
- **Course:**
  - The second line of defense is automated software testing: "static code analysis tools / LLMs", and fuzzing ("submit many varied inputs … a crash ⇒ likely overflow") [L05/s17].
  - Never ignore warnings: "warnings nearly always make sense" [L03/s17 notes]. The `gets` warning is "a clear indication" to switch [L05/s22 notes].
  - Secure coding aids: checklists, compiler security features, heeding warnings [L02/s15].
  - Code review is "usually done using automated code analysis tools" [L02/s16].
- **Applies when:** the repository contains first-party native code.
- **Look for:**
  - Builds without `-Wall -Wextra -Wformat=2 -Wformat-security`, or with warnings suppressed globally (`-w`, blanket `#pragma` disables).
  - No static analysis in CI: clang-tidy, the Clang static analyzer/`scan-build`, cppcheck, CodeQL, Coverity, Flawfinder `[added]`.
  - No fuzz targets for parsers of untrusted input: libFuzzer `LLVMFuzzerTestOneInput`, AFL++, `cargo fuzz`, `go test -fuzz`, OSS-Fuzz project files `[added]`.
  - No ASan/UBSan job in CI, and no boundary or oversized-input cases in the tests.
  - New parsers of untrusted input written in C/C++ without sandboxing (MEM-15) and no memory-safety roadmap. CISA/NSA ("Memory Safe Languages", 2025) recommend memory-safe languages for new code and a published migration plan for existing code `[added]`.
- **Language hints:** CMake presets/CI YAML (`.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`) · Rust `cargo clippy`, `cargo miri test` for `unsafe` code `[added]` · Go `go vet`, native fuzzing `[added]`.
- **Pass criteria:** warnings are on and at least the security-relevant ones fail the build (`-Werror=format-security`). At least one static analyzer runs regularly. Each untrusted-input parser has fuzz or sanitizer-enabled tests. New untrusted-input components use a memory-safe language or are sandboxed, or the repository documents a memory-safety roadmap `[added]`.
- **Verify before reporting:** the tooling may live in external CI or OSS-Fuzz configuration. Search the whole repository before reporting it as missing.
- **Secure pattern:** add `-Werror=format-security` (and more over time); add a sanitizer CI job (`-fsanitize=address,undefined`); add one fuzz harness per parser.
- **Insufficient fixes / anti-patterns:** running tools but ignoring their results; suppressing warnings to get a clean build; shipping sanitizer builds to production (ASan is a testing tool, not hardening `[added]`).
- **Rating hints:** info/low as a process gap. Medium if the code base has many unsafe patterns (MEM-01 to MEM-08) and no tooling at all.
- **Fix constraints (for remediation tasks):** introduce `-Werror` in stages (new warnings first, or per target) so the build does not break all at once. Use sanitizers only in test builds.

### MEM-17 — Type confusion and unchecked casts in native and unsafe code `[added]`

- **Classification:** Kingdom K1 Input Validation and Representation (`[added]` mapping) · STRIDE T, E, D · CWE-843, CWE-704, CWE-588 · OWASP ASVS 5.0 V1.4 (1.4.1) · typically a *bug*
- **Tier:** P2 — high-impact memory corruption that needs type and data-flow tracing
- **Course:** `[added]`, not taught. It extends the course rule that the peer's data must not be trusted [L05/s14 notes] from lengths to types: a record tag from input that decides how memory is interpreted is as dangerous as a length field from input. Mention this provenance in findings.
- **Applies when:** native or `unsafe` code interprets raw bytes as structs, uses tagged unions or `void*` payloads, or downcasts in class hierarchies based on data from input.
- **Look for:**
  - C++ `static_cast<Derived*>(base)` or C-style downcasts where an input-derived type field or record tag selects the dynamic type; `reinterpret_cast` between unrelated structs.
  - Tagged unions or `void*` payloads read according to an attacker-controlled tag without validating the tag and the payload size; tag and payload not updated together.
  - Raw buffers cast to structs (`(struct hdr *)buf`, `*(uint32_t *)(p + off)`) without size and alignment checks (the size half is MEM-02).
  - Type-ID → handler or vtable tables indexed by an input value without a bounds check, typical in native deserialisers and protocol dispatchers.
  - Foreign bytes reinterpreted in other languages: Rust `mem::transmute`, `ptr::read`, `&*(ptr as *const T)`; Go `unsafe.Pointer` casts; C# `Unsafe.As`, `MemoryMarshal.Cast`, `Marshal.PtrToStructure`; Python `ctypes.cast`/`from_buffer` on parsed data.
- **Language hints:** C `union` + `enum` tag; `memcpy` into a local struct instead of a pointer cast · C++ `dynamic_cast` with a null check, `std::variant` + `std::visit`, UBSan `-fsanitize=vptr` in tests · Rust enums, `zerocopy`/`bytemuck` checked casts instead of `transmute` · Go `encoding/binary` instead of `unsafe` · C# `MemoryMarshal.TryRead` after a length check.
- **Pass criteria:** downcasts are checked (`dynamic_cast` + null check, `std::variant`, Rust enums) or the tag and size are validated before the cast. Untrusted bytes are parsed field by field or with checked cast libraries, never reinterpreted in place. Tag and payload change together.
- **Verify before reporting:** is the type tag really input-derived, or set only by trusted code? Does a schema or parser layer validate it first? Are the types layout-compatible (a `#[repr(C)]` plain-data struct for which every bit pattern is valid)?
- **Secure pattern:** check `tag < N` and `len >= sizeof(T)`, copy into an aligned local struct (`memcpy(&hdr, buf, sizeof hdr)`), then dispatch through a `switch` with a rejecting `default`. In C++ use `std::variant`; in Rust use `zerocopy::FromBytes`/`bytemuck::try_from_bytes` or manual parsing.
- **Insufficient fixes / anti-patterns:** checking the tag after the cast; `assert` on the type (compiled out in release builds); enabling RTTI without actually using `dynamic_cast`.
- **Rating hints:** attacker-chosen type confusion in a network-reachable parser → high/critical (arbitrary read/write, vtable hijack). Local or trusted input only → low/medium.
- **Fix constraints (for remediation tasks):** keep wire formats and the ABI. Regression tests with every valid tag, an out-of-range tag and truncated payloads, in an ASan/UBSan test build.

## Dangerous function quick reference

| Unsafe construct | Why it is dangerous | Safer replacement | See |
|---|---|---|---|
| `gets` | No length parameter; "can't be used in a secure fashion" [L03/s10, L05/s21] | `fgets(buf, sizeof buf, stdin)` or `getline()` [L03/s17 notes]; strip the `\n` | MEM-04 |
| `strcpy`, `wcscpy`, `lstrcpy`, `_mbscpy` | No destination size | Course: `strncpy` [L05/s17] **plus** explicit NUL termination `[added]`; better `snprintf(d, sizeof d, "%s", s)`, `strlcpy` `[added]`, `strcpy_s` `[added]`; or a length check and reject | MEM-01, MEM-06 |
| `strcat`, `wcscat`, `lstrcat` | No destination size | `strncat(d, s, sizeof d - strlen(d) - 1)`, `strlcat` `[added]`, `snprintf` | MEM-01 |
| `sprintf`, `vsprintf`, `wsprintf` | Unbounded output | `snprintf`/`vsnprintf(dst, sizeof dst, …)` and check the result | MEM-01, MEM-10 |
| `scanf`/`sscanf`/`fscanf` with `%s` or `%[` without width | Unbounded | Width = size − 1 (`"%63s"` for 64 bytes), or `fgets` + parse | MEM-04 |
| `strncpy` | May leave the destination unterminated `[added]` | Terminate explicitly (`d[n-1] = '\0'`), or `strlcpy`/`snprintf` | MEM-06 |
| `memcpy`/`memmove`/`memccpy`/`bcopy` with a length from input | Length not validated against destination or source | Check `len <= dst_capacity` and `len <= src_available` first | MEM-01, MEM-02 |
| `printf(x)`, `fprintf(f, x)`, `sprintf(b, x)`, `syslog(p, x)`, `NSLog(x)` | Format string from input | `printf("%s", x)` (Lab 6 §6) | MEM-03 |
| `realpath(p, buf)` with a fixed buffer, `getwd` | Implicit `PATH_MAX` assumption `[added]` | `realpath(p, NULL)` + `free`, `getcwd(buf, size)` | MEM-01 |
| `alloca`, VLAs with a size from input | Stack exhaustion / stack clash `[added]` | Heap allocation with an upper bound | MEM-07 |
| `malloc(n * m)`, `realloc(p, n * m)` | Multiplication overflow `[added]` | `calloc(n, m)`, `reallocarray(p, n, m)`, explicit overflow check | MEM-07 |
| `atoi`, `atol`, `atof` | No error reporting; overflow is UB `[added]` | `strtol`/`strtoul` with `errno`, end pointer and range check | MEM-07 |
| `memset`/`bzero` on secrets before `free` | Removed by the optimizer [L03/s19] | `explicit_bzero`, `memset_s`, `SecureZeroMemory`, `OPENSSL_cleanse`, `sodium_memzero` | MEM-12 |
| `strtok`, `localtime`, `gmtime`, `asctime`, `ctime`, `gethostbyname` (threads) | Shared static state `[added]` | `strtok_r`, `localtime_r`, `getaddrinfo` | RACE |
| `tmpnam`, `tempnam`, `mktemp` | Predictable name, create race | `mkstemp`, `mkdtemp`, `tmpfile` | RACE |
| `access()` then `open()` | TOCTOU [L05/s28-31] | Open once, check on the descriptor | RACE |
| `rand`, `random`, `srand(time(…))` for secrets | Not a CSPRNG | `getrandom`, `arc4random_buf`, `RAND_bytes` | CRYPTO |
| `system`, `popen` with input | Command injection | `execve`/`posix_spawn` with an argument vector | INJ |

## Hardening flags quick reference

| Protection | GCC/Clang (Linux) | What it does | Limits (course) |
|---|---|---|---|
| Stack canaries | `-fstack-protector` [L05/s17 notes], `-fstack-protector-strong` (usual default `[added]`), `-fstack-protector-all` (all functions; Lab 6). `-fno-stack-protector` disables it: treat as a red flag [L05/s23] | Random canary between locals and saved `rbp`/return address, checked before return; on mismatch `*** stack smashing detected ***` and termination [L05/s18]. Random per start, low byte `0x00`, reorders locals (Lab 6 §3-4) | Does not stop adjacent-variable overwrites (Lab 6 §4, Exam Q2b), read overflows (Lab 6 §5) or format-string reads. Can be leaked and rewritten in place (Lab 6 §6). Terminates the program (DoS) |
| FORTIFY_SOURCE | `-D_FORTIFY_SOURCE=2` [L05/s17]; `=3` with GCC ≥ 12 / glibc ≥ 2.34 `[added]`; needs `-O1` or higher `[added]` | Bounds checks around `memcpy`, `strcpy`, `sprintf` etc., and restricts `%n` | Only when the compiler can determine the buffer size [L05/s17 notes] |
| PIE (needed for ASLR) | `-fPIE -pie` for executables, `-fPIC` for shared libraries | Position-independent code, so the code base address can be randomized | On Linux, ASLR of the executable requires PIE [L05/s19 notes] |
| ASLR | OS: `kernel.randomize_va_space = 2` (Lab 6 toggles 0/2, not persistent) | Randomizes stack, heap, library and PIE base addresses at load | The relative layout stays constant, so one leaked pointer is enough to recompute addresses (Lab 6 §6) |
| NX / DEP | Default; never `-z execstack`; GNU_STACK must not be `RWE` | No code execution from data segments such as the stack (Linux since 2.6.7) [L05/s19] | Bypassed by reusing existing code (ROP/gadgets [L05/s20]; Lab 6 §3 redirects to an existing function) |
| RELRO `[added]` | `-Wl,-z,relro,-z,now` (full RELRO) | GOT is read-only after load; symbols bound at start | — |
| Format warnings `[added]` | `-Wformat -Wformat-security` (better `-Werror=format-security`), `-Wformat=2` | Flags non-literal format strings (MEM-03) | A warning only, but warnings must not be ignored [L03/s17 notes] |
| General warnings `[added]` | `-Wall -Wextra -Wconversion -Wsign-conversion -Wuninitialized` | Finds MEM-06, MEM-07 and MEM-09 patterns | Noise; introduce in stages |
| Further hardening `[added]` | `-fstack-clash-protection`, `-fcf-protection` (x86 CET), `-D_GLIBCXX_ASSERTIONS`, `-ftrivial-auto-var-init=zero`; MSVC `/GS /DYNAMICBASE /NXCOMPAT /guard:cf /sdl` | Stack-clash probes, control-flow integrity, checked C++ containers, zero-initialized locals | Defense in depth only |
| Sanitizers (testing only) `[added]` | `-fsanitize=address,undefined` (ASan/UBSan), `-fsanitize=memory` (MSan, clang), `-fsanitize=thread` (TSan, see RACE), LeakSanitizer | Detect OOB, UAF, UB, uninitialized reads and leaks at runtime in tests and fuzzing | Not for production builds; overhead |

**Why protections do not solve the problem (5 reasons)** [L05/s20]:
1. No guarantee they are enabled or available; it depends on the compiler and platform.
2. Against some overflows they help not at all: read overflows (Heartbleed), format-string reads and adjacent-data overwrites.
3. New techniques circumvent them: ROP/gadgets, and leaking the canary or ASLR base first, then writing.
4. They usually terminate the program, which is an availability problem.
5. They are not offered on many mobile, embedded and sensor platforms.

## Course lessons & pitfalls (quick reference)
- A buffer overflow is a **write or read** beyond the buffer [L05/s4]. Read overflows can be catastrophic: Heartbleed leaked credentials and private keys (Lab 6 §5).
- Bug vs. vulnerability: an overflow is exploitable only if the attacker chooses the data (argv, local input, network). Network data means remote exploitation, the most critical case [L05/s13, L01/s17].
- Attackers do not use the official client, so client-side length limits mean nothing [L05/s14 notes].
- The course's central example is a safe `recv` of 12 bytes accumulated into a 256-byte buffer without a check. Look at the accumulation, not the single call [L05/s14].
- "Sound programming techniques is the only countermeasure that really works": check before every `memcpy`, and use `fgets` not `gets`, `strncpy` not `strcpy` [L05/s17, s32]. `strncpy` still needs manual NUL termination `[added]`.
- `gets` can never be used securely. Compiler warnings about it, about non-literal format strings and about uninitialized variables are findings, not noise [L05/s21-22, L03/s17 notes, Lab 6 §6].
- One NUL byte too many corrupts the saved `rbp` (Lab 6 §3). Budget `+1` for the terminator.
- Canaries do not help against adjacent-variable overwrites (Lab 6 §4, Exam Q2b), read overflows or format-string reads, and can be leaked (Lab 6 §6). Variable reordering under `-fstack-protector-all` is a side effect, not a fix.
- `printf(username)` vs `printf("%s", username)`: one missing argument leaks the stack, including the canary (Lab 6 §6).
- ASLR needs PIE, and the relative layout is constant, so one leaked pointer suffices (Lab 6 §6, [L05/s19 notes]).
- Never assume protections are on. Defaults differ between distributions (Lab 6 §3), so verify the build flags.
- Injected code runs with the program's privileges: least privilege limits the damage but does not remove the bug [L05/s16, Lab 2].
- Managed languages prevent application-level overflows, but the VM and native libraries can still be vulnerable. Keep them patched and treat JNI/FFI as C code [L05/s10].
- The compiler may remove the `memset` that clears a secret (K* insecure compiler optimization [L03/s19]).
- Memory leaks and unbounded reads are availability issues (K6). Raising memory limits "only moves the limit" (Lab 2).

## Boundaries
- **In scope:** memory-safety defects in first-party native code and at native boundaries. That includes C/C++/Obj-C/assembly, `unsafe` Rust/Go/C#, and JNI/cgo/ctypes/cffi/N-API/P/Invoke glue, plus the native build's hardening and test tooling.
- **Not here:**
  - Command injection through `system`/`popen`/`exec*` → INJ.
  - Path traversal and file handling semantics → FILE.
  - Insecure randomness (`rand`) and crypto API misuse → CRYPTO.
  - Hard-coded secrets → DATA.
  - Concurrency in native code (data races, `strtok`/`localtime` in threads, signal handlers, TOCTOU, temp files) → RACE. A use-after-free *caused* by a race is reported once: under RACE with a reference to MEM-08, or the other way round; never twice.
  - Known CVEs in vendored or third-party native libraries, and toolchain/dependency versions → CFG. MEM-13 records only that untrusted input reaches them.
  - Index-out-of-bounds exceptions and unbounded input in managed code (Java/.NET/Python/JS) → VAL (exhaustion from unlimited input) and ERR (uncaught exceptions → DoS). Memory-safe languages do not get MEM findings unless they contain `unsafe` or native code.
  - Deployment-wide least privilege (DB accounts, cloud IAM, containers in general) → CFG/DESIGN. MEM-15 covers only native code that parses untrusted input.
- **Exploit development:** do not write exploits, payloads or offset calculations. Describe impact at the "recognize and remediate" level. As evidence, show the oversized input reaching the sink (source → sink, capacity vs. maximum length).
