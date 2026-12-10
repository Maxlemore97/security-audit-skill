---
language: Example Language
aliases: [ext1, ext2]              # file extensions / names that select this profile
frameworks: [Framework A, Framework B]
---

<!--
HOW TO ADD A LANGUAGE PROFILE
- One file per language family. The recon agent selects profiles by the inventory's languages;
  auditors read the sections relevant to their module.
- Keep the section headings below EXACTLY (auditors jump to them by name). Leave a section with
  "n/a" rather than deleting it.
- Prefer concrete, grep-able API names. Each bullet: dangerous construct -> safe alternative.
- If a language has no profile, auditors fall back to reference/languages/_generic.md.
-->

# Example Language - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
Idiomatic project layout, how to find build/test/lint commands, common security linters/SAST
(with the command), dependency audit command, how frameworks are configured.

## Sources (untrusted input)
Where attacker-controlled data enters: HTTP params/body/headers/cookies, CLI args, env, files,
sockets, message queues, DB reads (second order), deserialized objects, IPC.

## Input validation
Framework validation mechanisms (annotations, schema validators), canonicalization helpers.

## SQL / NoSQL
Dangerous: ... Safe: ...

## OS command execution
## Code evaluation / expression languages / templates (SSTI)
## Deserialization
## XML parsing (XXE)
## Output encoding / XSS
## Files & paths (traversal, upload)
## Outbound requests (SSRF)
## Cryptography & randomness
## Password hashing
## Sessions, cookies & tokens (JWT)
## Authentication & access control mechanisms
## CSRF / CORS / security headers
## Error handling & logging
## Secrets & configuration
## Concurrency
## Memory safety / native interop
## Dependency & build security
