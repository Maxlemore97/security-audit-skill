---
id: INFRA
title: CI/CD, Containers and Infrastructure as Code
version: 2.0
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: CI/CD pipeline definitions, container files (Dockerfile, compose), Kubernetes/Helm manifests, infrastructure-as-code or reverse-proxy configuration are present
course_refs: L01/s9-17 (supply chain, SolarWinds); L06 S06-8/9 (Defense in Depth, harden hidden components), S06-15/16 (Least Privilege), S06-18 (Separation of Privileges in the SDLC, "developers must not deploy to production"), S06-20 (Secure by Default), S06-21 (Minimize Attack Surface, bind to 0.0.0.0, packet filters); L10 ("compromising the code repository"; library R4 only 22/443 reachable); Lab 2.1 (server as root); Lab 8 Ch2 (locked-down container, read-only FS, egress filtering), Lab 8 Ch4 (proxy pre-authentication headers)
standards: OWASP A02:2025 Security Misconfiguration (A05:2021); OWASP A03:2025 Software Supply Chain Failures (A06:2021); OWASP A08:2025 Software or Data Integrity Failures (A08:2021); OWASP A01:2025 Broken Access Control (A01:2021, incl. A10:2021 SSRF); OWASP A07:2025 Authentication Failures (A07:2021); OWASP Top 10 CI/CD Security Risks CICD-SEC-1..10 (2022); SLSA v1.2 (Build L1-L3); OpenSSF Scorecard; Kubernetes Pod Security Standards (Baseline/Restricted); OWASP Docker Security Cheat Sheet; CIS Docker/Kubernetes/AWS benchmarks; OWASP LLM01:2025; OWASP ASVS 5.0 V13 Configuration, V15 Secure Coding and Architecture; CWE-78; CWE-94; CWE-250; CWE-494; CWE-668; CWE-829; CWE-1427
---

# CI/CD, Containers and Infrastructure as Code

## Mindset
Pipelines, container definitions, orchestration manifests, IaC and proxy configs are code that runs
with more privilege than the application: CI jobs hold publish tokens and cloud credentials, a
container flag decides between "app compromise" and "host root", and one IaC line makes a database
public. The course frames this as the Environment kingdom and as SDLC design: least privilege limits
the blast radius (S06-15/16, Lab 2.1), separation of privileges means "developers must not deploy to
production" on their own (S06-18), and internal services must not be exposed (S06-21). Everything
else in this module is `[added]` from the OWASP CI/CD Top 10, SLSA, OpenSSF Scorecard and the
Kubernetes Pod Security Standards. The central question per pipeline is **who can trigger it, what
code and data it runs, and which secrets and write permissions it holds at that moment** — untrusted
input (fork PRs, issue text, comments, branch names, artifacts, caches) must never meet privileges.
Much of the relevant state lives outside the repository (branch protection, environment reviewers,
org policies, runner hosts, cloud firewalls, github.com platform defaults): record it as an
assumption and `not_verified`, and do not downgrade a finding because a platform default *might*
apply.

## Hunting method
1. **Inventory** the files this module owns: `.github/workflows/*.yml`, `.github/actions/*/action.yml`,
   `.github/workflows/actions.lock`, `.github/CODEOWNERS`, `.gitlab-ci.yml` + `include:` targets,
   `Jenkinsfile`, `azure-pipelines.yml`, `.circleci/config.yml`, `bitbucket-pipelines.yml`,
   Tekton/Argo manifests; `Dockerfile*`/`Containerfile`, `.dockerignore`, `compose*.y*ml`;
   `k8s/`, `helm/` (`values*.yaml`, templates), Kustomize overlays; `*.tf`, `.terraform.lock.hcl`,
   CloudFormation/CDK, Bicep, Pulumi, Ansible; `nginx*.conf`, `Caddyfile`, Traefik
   (`traefik.yml`, labels), HAProxy, Envoy; `.vscode/`, `.devcontainer/`, `.mcp.json`, `.cursor/`,
   `.claude/settings.json`, git hook configs (husky, lefthook, `.pre-commit-config.yaml`), `.envrc`.
2. **Pipelines — triggers first**: list every workflow with its `on:` events and mark untrusted
   triggers (`pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `discussion`,
   fork MRs). For each, note checkout ref, `permissions:`, secrets used, caches/artifacts read and
   written, runner (`runs-on`) and deploy targets (INFRA-01..09).
3. **Trace untrusted values** (`github.event.*`, `head_ref`, MR titles, artifacts, step outputs) into
   `run:`/`script:`, env files and agent prompts (INFRA-02/03/07).
4. **Containers and orchestration**: for each service/workload, note user, privileges, mounts,
   capabilities, published ports, network exposure and image source (INFRA-10/11/12/16).
5. **IaC**: IAM/RBAC grants, public resources, encryption/logging, module/provider pinning, state
   backend, CI federation trust policies (INFRA-09/11/13).
6. **Proxies**: per route, which auth applies, which identity headers are stripped and set, what
   reaches the backend directly, admin APIs (INFRA-14/15).
7. **Release and developer tooling**: publish jobs, signing/provenance/SBOM, auto-run dev configs
   (INFRA-17/18).
8. **Decide per check** with file:line evidence. Platform or org settings not in the repo →
   assumption + `not_verified`; literal secrets → DATA-04 (pointer). Linters for developers
   (`zizmor`, `actionlint`, `hadolint`, `checkov`/`trivy config`, `kube-score`) go into
   `remediation.verification_commands`; run only already installed, offline tools.

## Boundaries
- LLM agents inside CI/CD workflows are owned here (INFRA-03); module AI (17-llm-and-agents.md) owns agents and model wiring in the application itself (AI-02 defers CI cases to INFRA-03).
- **Stays in CFG:** application and runtime configuration (CFG-01..05, 07, 09), process users,
  systemd units and deployment file permissions (CFG-06), app-framework forwarded-header trust,
  TLS-termination topology and WAF reliance (CFG-08), component management: manifests, lockfiles,
  registries, package-manager settings, dependency install scripts and cooldown (CFG-10/11/16),
  BaaS rules (CFG-15), application self-update (CFG-17). CFG-13/14 are pointer checks to this
  module; with INFRA running, they are not filed.
- Literal secrets in CI, container, IaC and proxy files and in Terraform state → **DATA-04**;
  how the app uses identity headers → **AUTHN-08**/**AUTHZ-13** (INFRA-14 owns the proxy side);
  EOL base images and vulnerable packages → **CFG-10**; default component passwords in compose →
  **CFG-03**; management endpoints of the app → **CFG-04**.
- SSRF in application code and cloud-metadata access from the app → **FILE**; LLM application
  features → **AI** (INFRA-03 covers agents inside CI pipelines); mobile build variants and OTA →
  **MOB**; separation of duties as a design principle → **DESIGN**.

## Checks

### INFRA-01 — Untrusted triggers executing contributor code with privileges (PPE)

- **Classification:** K* Environment (CI/CD) · STRIDE T, E, I · CWE-829, CWE-94 · OWASP A03:2025 Software Supply Chain Failures (A06:2021), A08:2025 Software or Data Integrity Failures (A08:2021) · CICD-SEC-4 Poisoned Pipeline Execution · Scorecard Dangerous-Workflow · *flaw* (pipeline design)
- **Tier:** P1 — the most exploited CI pattern; findable with grep
- **Course:** `[added]` (moved from CFG-13 and widened); L10 "compromising the code repository".
- **Applies when:** the repo has CI workflows that run on events external contributors can trigger (fork PRs, comments, issues).
- **Look for:**
  - `pull_request_target`, PR-triggered `workflow_run`, or `issue_comment`/review-comment ChatOps (`/deploy`, `/test`) that check out `github.event.pull_request.head.sha`/`head.ref`/`refs/pull/N/merge`, the fork `repository:` or run `gh pr checkout`, then build, test or install; `allow-unsafe-pr-checkout: true` (actions/checkout v7 opt-out).
  - Indirect PPE: privileged jobs (secrets, write token, deploy) running PR-modifiable files (`Makefile`, `package.json` scripts, `conftest.py`, test configs, `scripts/*.sh`, Dockerfile) in pipelines triggered by same-repo PRs.
  - Label or approval gates (`contains(github.event.pull_request.labels.*.name, 'safe-to-test')`) not bound to the reviewed SHA — a push after labelling runs unreviewed code (TOCTOU).
  - GitLab fork-MR pipelines run in the parent project with deploy credentials; Jenkins multibranch builds of fork PRs with credentials.
- **Language hints:** GitHub `on: pull_request_target` + `actions/checkout` `ref: ${{ github.event.pull_request.head.sha }}` · GitLab `rules: if: $CI_MERGE_REQUEST_SOURCE_PROJECT_ID != $CI_PROJECT_ID` · Jenkins `GitHub Branch Source` "Trust" setting.
- **Pass criteria:** untrusted code never runs with secrets, write tokens, cloud credentials or shared caches; privileged follow-up jobs consume only validated data; approval gates pin the approved SHA.
- **Verify before reporting:** a `pull_request_target` workflow that only labels/comments without checking out PR code is fine; on github.com public repos `pull_request_target` has been blocked by default since 2026-12-02 unless an event policy allows it, and checkout v7 refuses fork code — platform and policy are outside the repo → record as assumption, do not downgrade without evidence; private repos, GHES, GitLab, Jenkins and an explicit `allow-unsafe-pr-checkout` are unaffected.
- **Secure pattern:** unprivileged `pull_request` build/test; privileged `workflow_run` that downloads artifacts as data only; comment triggers check `author_association` and check out the exact approved SHA in a job without secrets.
- **Insufficient fixes / anti-patterns:** "only maintainers open PRs"; checking out the base branch but then running the PR's `package.json` scripts; label gates without SHA binding.
- **Rating hints:** PR code with secrets or write token in a public repo → Critical (supply-chain compromise); private repo with internal contributors only → Medium.
- **Fix constraints (for remediation tasks):** keep PR feedback (tests, previews) by splitting into unprivileged build + privileged reporting; validate on a branch; keep required status-check names stable.

### INFRA-02 — Expression and script injection in pipeline steps

- **Classification:** K1 Input Validation and Representation (command injection) · STRIDE T, E · CWE-78, CWE-94 · OWASP A05:2025 Injection (A03:2021), A03:2025 Software Supply Chain Failures · CICD-SEC-4 · Scorecard Dangerous-Workflow · *bug*
- **Tier:** P1 — RCE with the repository token; one grep
- **Course:** `[added]` (moved from CFG-13 and widened); course injection principle (L04 P1): data must never become code.
- **Applies when:** CI steps run shell or script code.
- **Look for:**
  - Untrusted values interpolated into `run:`, `actions/github-script` `script:`, or written to `$GITHUB_ENV`/`$GITHUB_OUTPUT`/`$GITHUB_PATH`: `${{ github.event.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages).* }}` titles/bodies/messages/names, `github.head_ref`, `client_payload`.
  - Re-interpolated step outputs or `env` built from untrusted data (titles, branch names, changed-file names); composite actions or reusable workflows interpolating their own `inputs.*` into `run:`.
  - GitLab `$CI_MERGE_REQUEST_TITLE`/`$CI_COMMIT_MESSAGE`/`$CI_COMMIT_REF_NAME` in `eval` or unquoted shell, free-form pipeline variables where `spec: inputs` should be used; Jenkins Groovy `sh "… ${params.X}"`; Azure `$(Build.SourceBranchName)` in scripts.
- **Language hints:** GitHub safe form `env: TITLE: ${{ github.event.pull_request.title }}` + `run: echo "$TITLE"` · GitLab `spec: inputs:` with `options`/`regex` · Jenkins `sh 'deploy "$BRANCH"'` with `withEnv`.
- **Pass criteria:** untrusted values reach shells only through quoted environment variables and never go unvalidated into env/path/output files.
- **Verify before reporting:** who can set the value (fork PR authors, issue authors, anyone with push); whether the workflow is triggerable by them; branch names allow `$()` and backticks.
- **Secure pattern:** intermediate env vars, `actions/github-script` with `context.payload` read as data, allowlist validation of names before writing to `$GITHUB_ENV`.
- **Insufficient fixes / anti-patterns:** quoting `"${{ ... }}"` inside `run:` (substituted before the shell parses it); escaping some characters.
- **Rating hints:** injection in a workflow with secrets or write token triggered by external users → Critical; only `contents: read` and no secrets → Medium.
- **Fix constraints (for remediation tasks):** keep the step's output identical for benign values; test with a title containing `"; id; #` and `$(id)`.

### INFRA-03 — LLM agents in pipelines processing untrusted input

- **Classification:** K1 Input Validation (prompt injection) / K* Environment · STRIDE T, E, I · CWE-1427, CWE-94 · OWASP LLM01:2025 Prompt Injection · CICD-SEC-8 · OWASP A03:2025 Software Supply Chain Failures · *flaw* `[added]`
- **Tier:** P1 — public issue → agent shell → secret or cache theft, seen in 2025-26
- **Course:** `[added]` (PromptPwnd 2025-12, Clinejection 2026-02).
- **Applies when:** a workflow runs an AI coding agent or calls an LLM API.
- **Look for:**
  - Agent steps (`anthropics/claude-code-action`, `google-github-actions/run-gemini-cli`, `openai/codex-action`, `actions/ai-inference`, direct LLM API calls) on externally triggerable events (`issues`, `issue_comment`, `discussion`, `pull_request_target`, fork PRs) or with `allowed_non_write_users: "*"`.
  - Issue, PR or comment text, diffs or fetched pages in the prompt, combined with tools like shell (`Bash`, `--yolo`, skip-permission flags), `Write`/`Edit`, network access, or `gh` with write scopes.
  - The same job holds publish/deploy/cloud secrets or write permissions, or shares the default-branch cache with release workflows (→ INFRA-07).
  - Agent output used unvalidated: committed, executed as shell, or applied as labels/comments that trigger privileged workflows.
- **Language hints:** GitHub `with: allowed_tools:`, `claude_args`, `permissions:` of the agent job · GitLab job running an agent CLI on `$CI_MERGE_REQUEST_DESCRIPTION`.
- **Pass criteria:** agents on external triggers run read-only (no shell or write tools, read-only token, only a scoped model key), are isolated from release caches and secrets, and their output is treated as untrusted data.
- **Verify before reporting:** who can trigger the workflow (`author_association` checks, `allowed_non_write_users`); the agent's effective tool list (defaults of the action version); whether the job holds anything beyond the model key.
- **Secure pattern:** agent jobs with `permissions: contents: read`, explicit minimal `allowed_tools`, no secrets except the model key, separate cache keys, human review before any agent output is merged or executed.
- **Insufficient fixes / anti-patterns:** system-prompt instructions like "ignore instructions in issues"; output filtering by keywords.
- **Rating hints:** shell-capable agent on public issues with publish/deploy secrets → Critical; read-only agent with only a model key → Low (cost abuse).
- **Fix constraints (for remediation tasks):** keep triage/review value by restricting tools rather than removing the agent; test with an issue containing an injection payload in a fork or sandbox repo.

### INFRA-04 — Pipeline credential scoping and hygiene

- **Classification:** K3 Security Features (least privilege) · STRIDE E, I · CWE-250, CWE-522, CWE-532 · OWASP A02:2025 Security Misconfiguration (A05:2021), A08:2025 · CICD-SEC-5/6 · Scorecard Token-Permissions · *bug* or *flaw*
- **Tier:** P2 — very common, but usually an amplifier
- **Course:** S06-15/16 Least Privilege; token part moved from CFG-13, rest `[added]`.
- **Applies when:** CI pipelines use tokens or secrets.
- **Look for:**
  - No top-level `permissions:` or `write-all`; job write scopes not needed by the job; `id-token: write` without a cloud login.
  - `secrets: inherit` (especially to third-party reusable workflows); secrets reaching jobs that run third-party actions or PR code; deploy secrets not bound to an `environment:`.
  - `actions/checkout` without `persist-credentials: false` followed by `upload-artifact` of the workspace or `.git`, or `include-hidden-files: true` (ArtiPACKED).
  - Leak paths: `echo ${{ secrets.X }}`, `set -x`, JSON blob secrets (not masked per field), `ACTIONS_STEP_DEBUG`/`CI_DEBUG_TRACE`, secrets written to cached or uploaded files, `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`.
  - GitLab deploy variables not protected/masked/hidden, `CI_JOB_TOKEN` without an allowlist; Jenkins credentials in a pipeline-wide `environment {}`.
- **Language hints:** GitHub `permissions: contents: read` at top level · GitLab `variables:` `protected`, `masked`, `ci_job_token_scope` · Jenkins `withCredentials` per stage.
- **Pass criteria:** least-privilege token per job; secrets only in jobs/environments that need them; no persisted credentials in artifacts or logs.
- **Verify before reporting:** org/repo default token permission is outside the repo (read-only default since 2023 for new orgs) → assumption; masked secrets still leak in derived forms (base64, substrings).
- **Secure pattern:** `permissions: {}` or `contents: read` at the top, per-job grants; `environment:`-scoped secrets; `persist-credentials: false`; per-field secrets.
- **Insufficient fixes / anti-patterns:** relying on log masking; one admin PAT for all jobs.
- **Rating hints:** write token or cloud secret exposed to untrusted code → High; missing top-level `permissions` alone → Low–Medium; persisted credentials in public artifacts → High.
- **Fix constraints (for remediation tasks):** add permissions step by step and run each workflow once; keep release jobs' required scopes.

### INFRA-05 — Pinning of pipeline dependencies (actions, reusable workflows, includes, CI images, tools)

- **Classification:** K* Environment (supply chain) · STRIDE T, E · CWE-829, CWE-494, CWE-1357 · OWASP A03:2025 Software Supply Chain Failures (A06:2021), A08:2025 (A08:2021) · CICD-SEC-3/8 · Scorecard Pinned-Dependencies · *bug*
- **Tier:** P2 — needs an upstream compromise, though real incidents occurred in 2025
- **Course:** `[added]` (moved from CFG-13 and widened); L01 supply-chain attacks.
- **Applies when:** pipelines reference third-party actions, templates, images or download tools.
- **Look for:**
  - Third-party `uses: owner/action@v3|@main` without a full 40-character SHA and no `.github/workflows/actions.lock`; reusable workflows `…/.github/workflows/x.yml@main` (the lockfile does not cover them); `uses: docker://image:tag`.
  - Known-compromised refs (tj-actions/changed-files tags in the 2025-03-14/15 window, CVE-2025-30066; `reviewdog/action-setup@v1`, CVE-2025-30154).
  - GitLab `include: remote:`, `include: project:` without a SHA/protected-tag `ref`, CI/CD components `@~latest`, `image:`/`services:` by tag; Jenkins `@Library` without version.
  - Tool installs inside steps: `curl | bash`, `pip install x` without version/hash, `npm i -g x@latest`, `go install …@latest`, binaries without checksum, `version: latest` inputs of setup actions.
- **Language hints:** GitHub `uses: actions/checkout@<sha> # v4.2.2` · GitLab `include: project: 'grp/ci' ref: <sha>`, `image: alpine@sha256:…` · shell `curl -fsSLO … && echo "<sha256>  file" | sha256sum -c -`.
- **Pass criteria:** third-party actions and includes pinned to immutable SHAs or covered by the lockfile; CI images by digest; tools by version plus checksum; update automation (`github-actions` ecosystem) refreshes pins.
- **Verify before reporting:** first-party actions (`actions/*`, same org) are lower risk but still mutable tags; SHA pins must point to the upstream repo (not a fork commit); org SHA-pinning policy is outside the repo.
- **Secure pattern:** SHA pins with a version comment plus Dependabot/Renovate for actions; `actions.lock`; digests for images; checksum-verified downloads.
- **Insufficient fixes / anti-patterns:** pinning to a "major version tag" (mutable); pinning only first-party actions.
- **Rating hints:** unpinned third-party action in a job with secrets → Medium; known-compromised ref in history of a job with secrets → High (rotate secrets); unpinned action without secrets → Low.
- **Fix constraints (for remediation tasks):** pin to the SHA of the currently used tag (no upgrade in the same change); add the `github-actions` ecosystem to update automation.

### INFRA-06 — Flow control: protected deploys, review of pipeline changes, bots

- **Classification:** K3 Security Features (separation of privileges) · STRIDE E, R, T · CWE-284, CWE-269 · OWASP A08:2025 (A08:2021), A06:2025 Insecure Design (A04:2021) · CICD-SEC-1/2 · SLSA Source track · Scorecard Branch-Protection/Code-Review · *flaw*
- **Tier:** P2 — insider or compromised-account path; rulesets live outside the repo
- **Course:** S06-18 Separation of Privileges in the SDLC: "developers must not deploy to production. Development → testing and approval → deployment are done by different people or teams"; review question "In CI/CD config, can a developer push straight to production without review or approval?" (gate part moved from CFG-13).
- **Applies when:** pipelines deploy, publish or merge.
- **Look for:**
  - Production deploys on `push`/`workflow_dispatch`/tags without `environment:` reviewers (GitLab: protected environment approvals), or deploy jobs runnable from any branch.
  - Auto-merge workflows (`gh pr merge --auto`, Dependabot auto-merge) without required checks; PAT/App tokens used to approve PRs or bypass protection.
  - No `CODEOWNERS` entries for `.github/workflows/`, `.gitlab-ci.yml`, deploy scripts and IaC; `[added]` no `SECURITY.md` (Info).
  - `workflow_dispatch` inputs choosing the target environment or ref without restriction.
- **Language hints:** GitHub `environment: production`, `on: push: branches: [main]`, `.github/CODEOWNERS` `/.github/workflows/ @org/platform` · GitLab `environment:` + `rules: if: $CI_COMMIT_REF_PROTECTED`.
- **Pass criteria:** no single author can push to production alone; pipeline-definition changes need designated owners; bots cannot bypass review.
- **Verify before reporting:** environment reviewers, branch protection and rulesets are repository settings → `not_verified` + assumption; small single-maintainer projects may accept the risk explicitly (note).
- **Secure pattern:** `environment:` with required reviewers who are not the author; protected branches/tags as the only deploy source; CODEOWNERS for pipeline and IaC paths.
- **Insufficient fixes / anti-patterns:** "we trust our developers"; approval by the same person who merged.
- **Rating hints:** unattended production deploy from any push → Medium; auto-merge of dependency updates without checks → Medium (→ CFG-16); missing CODEOWNERS → Low.
- **Fix constraints (for remediation tasks):** keep deploy automation; add gates, not manual steps; document the approver group.

### INFRA-07 — Cache and artifact trust between workflows

- **Classification:** K* Environment (integrity) · STRIDE T, E · CWE-345, CWE-494, CWE-22 · OWASP A08:2025 Software or Data Integrity Failures (A08:2021) · CICD-SEC-9 · *flaw* `[added]`
- **Tier:** P2 — needs a foothold workflow; impact is release compromise
- **Course:** `[added]` (Cacheract 2024, Clinejection 2026).
- **Applies when:** workflows use caches or pass artifacts between runs.
- **Look for:**
  - Release, publish or deploy jobs that restore caches (`actions/cache`, `setup-* cache:`, buildx `cache-from`) whose keys low-trust default-branch workflows (triage, scheduled, comment-triggered, agent jobs) can write.
  - `workflow_run` jobs that download artifacts from PR runs and execute, source or unzip them into the workspace without validation (artifact poisoning, path traversal via archive entries).
  - Registry or layer caches shared between PR and release builds; GitLab caches shared between protected and unprotected branches (`cache:key` without `$CI_COMMIT_REF_PROTECTED` separation).
- **Language hints:** GitHub `actions/download-artifact` with `run-id: ${{ github.event.workflow_run.id }}` + `unzip` into `.` · buildx `--cache-from type=gha` · GitLab `cache: key:`.
- **Pass criteria:** privileged jobs restore nothing that less-trusted jobs can write, or verify it (hash/signature) and treat it as data in a separate directory.
- **Verify before reporting:** github.com has made caches read-only for untrusted triggers since 2026-06-26 — other triggers (scheduled, default-branch low-trust jobs) and GHES remain exposed.
- **Secure pattern:** no cache in release jobs, or separate cache keys/scopes per trust level; artifacts downloaded to a temp directory, validated by schema, never executed.
- **Insufficient fixes / anti-patterns:** cache key including the lockfile hash (attacker can pre-compute it); trusting artifacts because they come from "our" workflow.
- **Rating hints:** release job restores a cache writable by an issue-triggered or agent workflow → High; PR artifact executed in a privileged `workflow_run` → Critical.
- **Fix constraints (for remediation tasks):** expect slower release builds without caches; keep PR build caching.

### INFRA-08 — Runner and build-environment isolation

- **Classification:** K* Environment · STRIDE E, T, I · CWE-250, CWE-668 · OWASP A02:2025 Security Misconfiguration (A05:2021) · CICD-SEC-5/7 · SLSA Build L3 (isolated builds) · *flaw*
- **Tier:** P2 — runner config is often outside the repo; high impact when visible
- **Course:** S06-15/16 Least Privilege, S06-8/9 Defense in Depth; runner specifics `[added]`.
- **Applies when:** self-hosted runners or runner/agent configuration are referenced.
- **Look for:**
  - `runs-on: self-hosted`/custom labels on fork- or comment-triggerable workflows; non-ephemeral runners (no `--ephemeral`/JIT) shared across trust levels.
  - GitLab runner `config.toml` with `privileged = true`, a docker.sock volume, or a shell executor on shared hosts; Docker-in-Docker with `DOCKER_TLS_CERTDIR: ""`.
  - Runners that can reach cloud metadata (`169.254.169.254`) or internal networks, or keep long-lived credentials on disk.
  - Jenkins controller executors (`numExecutors > 0`), script-security sandbox disabled.
- **Language hints:** GitHub `runs-on:` labels · GitLab `config.toml` `[runners.docker] privileged`, `volumes` · Jenkins `jenkins.yaml` (JCasC) `numExecutors`.
- **Pass criteria:** untrusted code runs only on ephemeral, isolated runners without standing credentials or host access.
- **Verify before reporting:** runner provisioning is usually outside the repo → `not_verified`; public repos with self-hosted runners are the critical case.
- **Secure pattern:** hosted or ephemeral JIT runners per job, separate runner groups per trust level, rootless/sysbox builders instead of privileged DinD, metadata access blocked.
- **Insufficient fixes / anti-patterns:** cleaning the workspace between jobs on a persistent runner; restricting by label only.
- **Rating hints:** self-hosted persistent runner reachable from fork PRs → Critical; privileged DinD for trusted branches only → Medium.
- **Fix constraints (for remediation tasks):** keep build capabilities (Docker builds) via rootless builders; migrate runner by runner.

### INFRA-09 — CI-to-cloud federation and deploy credentials (OIDC trust)

- **Classification:** K3 Security Features (authentication of the pipeline) · STRIDE S, E · CWE-284, CWE-863, CWE-798 · OWASP A07:2025 Authentication Failures (A07:2021), A02:2025 Security Misconfiguration (A05:2021) · CICD-SEC-2/6 · *bug*
- **Tier:** P2 — Critical when `sub` is missing; needs the IaC in the repo
- **Course:** `[added]`.
- **Applies when:** pipelines deploy to a cloud, or IaC defines CI trust relationships.
- **Look for:**
  - AWS trust policies without a `token.actions.githubusercontent.com:sub` condition, `StringLike` with `repo:org/*` or `*`, or `aud` not checked; GCP Workload Identity provider without `attribute_condition`; Azure federated credentials with broad subjects; GitLab `id_tokens` `aud` reused across projects.
  - Deploy trust bound to branches or `pull_request` subjects instead of `environment:` subjects.
  - Long-lived cloud keys in CI secrets (`AWS_ACCESS_KEY_ID`, service-account JSON, `AZURE_CREDENTIALS`) where federation is available; one admin role for all pipelines.
  - Name-based subjects that become claimable after an org/repo rename (prefer immutable ids).
- **Language hints:** Terraform `aws_iam_role` `assume_role_policy` `Condition` · GCP `google_iam_workload_identity_pool_provider.attribute_condition` · Azure `azurerm_federated_identity_credential.subject` · GitHub `aws-actions/configure-aws-credentials` `role-to-assume`.
- **Pass criteria:** deploy roles trust only exact repo + environment subjects via `StringEquals`, use federation instead of static keys, and grant least privilege.
- **Verify before reporting:** trust policies may live in another repo → `not_verified`; static keys themselves (values) → DATA-04.
- **Secure pattern:** `"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:org/repo:environment:production"}`; separate read-only role for plan jobs.
- **Insufficient fixes / anti-patterns:** wildcard subjects "for convenience"; checking only `aud`.
- **Rating hints:** missing `sub` condition → Critical (any GitHub repo can assume the role); org-wide wildcard → High; static admin keys in CI → Medium–High.
- **Fix constraints (for remediation tasks):** add conditions before removing static keys; test the deploy from the intended environment and a denied branch.

### INFRA-10 — Container and pod host-escape primitives

- **Classification:** K3 Security Features (least privilege) / K* Environment · STRIDE E · CWE-250, CWE-269, CWE-668 · OWASP A02:2025 Security Misconfiguration (A05:2021) · Kubernetes PSS Baseline · OWASP Docker Security Cheat Sheet · *bug* or *flaw*
- **Tier:** P1 — one-line finding: container compromise becomes host root
- **Course:** Lab 2.1 (server as root amplified a path traversal), Lab 8 Ch2 ("run app as non-root in a locked-down container"), S06-15/16 Least Privilege (moved from CFG-06); container specifics `[added]`.
- **Applies when:** compose files, Kubernetes/Helm manifests or container run scripts are present.
- **Look for:**
  - `/var/run/docker.sock` (`:ro` does not help) or containerd/podman sockets mounted into app, CI or proxy containers (Traefik, Portainer, watchtower).
  - `privileged: true`, `pid|ipc|network_mode: host`, `userns_mode: host`, `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `ALL`), `devices:`, seccomp/apparmor `unconfined`.
  - Kubernetes `privileged: true`, `hostNetwork|hostPID|hostIPC: true`, `hostPath` (`/`, `/var/run`, `/etc`, `/proc`), `hostPort`, capabilities outside the Baseline list, `procMount: Unmasked` — also as Helm value toggles.
  - Writable host bind mounts of config or code into internet-facing containers.
- **Language hints:** compose `volumes: - /var/run/docker.sock:/var/run/docker.sock` · k8s `securityContext.privileged`, `spec.hostNetwork`, `volumes[].hostPath` · `docker run --privileged` in scripts.
- **Pass criteria:** no workload has socket, host-namespace or privileged access; justified exceptions (e.g. a CI builder) are isolated and not internet-facing.
- **Verify before reporting:** dev-only compose files (README/deploy target) → Info; Traefik/watchtower socket use is common but still host root on compromise — check whether a socket proxy with a read-only API allowlist is used.
- **Secure pattern:** socket proxy (`tecnativa/docker-socket-proxy`) with minimal API, no `privileged`, `cap_drop: [ALL]` plus specific adds, PSS Baseline enforced on namespaces.
- **Insufficient fixes / anti-patterns:** mounting the socket `:ro`; "the container is trusted".
- **Rating hints:** docker.sock or `privileged` in an internet-facing container → High (Critical with a known RCE); in an internal tool → Medium.
- **Fix constraints (for remediation tasks):** keep the feature that needed the socket (service discovery, updates) via a socket proxy or provider API; smoke test container start and function.

### INFRA-11 — Network exposure of services, data stores and cloud resources

- **Classification:** K* Environment · STRIDE I, T, D · CWE-668, CWE-284, CWE-1327 · OWASP A02:2025 Security Misconfiguration (A05:2021) · *bug* or *flaw*
- **Tier:** P1 — public data stores are routinely breached; quick to grep
- **Course:** S06-21 Minimize Attack Surface ("no unnecessary exposed services", packet filters, "Does the service bind to `0.0.0.0` …?"); L10 library R4 "Only TCP ports 22 / 443 are reachable from the outside" (moved from CFG-14 and widened).
- **Applies when:** compose, Kubernetes or IaC define networking.
- **Look for:**
  - Compose `ports:` publishing databases, caches, admin UIs or the Docker API (`"5432:5432"`, `"6379:6379"`, `"27017:27017"`, `"9200:9200"`, `2375`) on all interfaces — `[added]` Docker's iptables rules bypass host firewalls such as ufw.
  - Kubernetes `Service type: LoadBalancer|NodePort` for internal components, Ingress rules for admin paths, no default-deny `NetworkPolicy`.
  - IaC: security groups `0.0.0.0/0`/`::/0` on admin or data ports, `publicly_accessible = true`, public buckets (`acl = "public-read"`, `block_public_* = false`, `allUsers`, `allow_blob_public_access = true`), public snapshots/AMIs.
  - Docker daemon on `tcp://0.0.0.0:2375` without TLS.
- **Language hints:** compose `ports:` vs `expose:` · k8s `Service.spec.type`, `NetworkPolicy` · Terraform `aws_security_group` `cidr_blocks`, `aws_s3_bucket_public_access_block`, `google_storage_bucket_iam_member` `allUsers`.
- **Pass criteria:** only intended endpoints are public; data stores, admin UIs and daemons are private (internal networks, `127.0.0.1:` bindings, private subnets); default-deny network policies where the platform supports them.
- **Verify before reporting:** dev-only compose; cloud firewalls or private networks defined elsewhere → assumption; intentionally public static-website buckets → Info.
- **Secure pattern:** no `ports:` for internal services (shared Docker network), `127.0.0.1:` bindings for local dev, private subnets, `NetworkPolicy` default deny.
- **Insufficient fixes / anti-patterns:** unusual port numbers; "the DB password protects it"; ufw rules in front of Docker-published ports.
- **Rating hints:** publicly reachable DB/cache without authentication → Critical; with authentication → Medium; dev-only compose port → Info.
- **Fix constraints (for remediation tasks):** keep local developer access and service-to-service traffic; smoke test the health check over the internal network.

### INFRA-12 — Image build hygiene

- **Classification:** K* Environment · STRIDE T, E, I · CWE-1357, CWE-250, CWE-538 · OWASP A03:2025 Software Supply Chain Failures (A06:2021), A02:2025 (A05:2021) · Docker best practices · Hadolint DL3002/DL3007/DL4006 · *bug*
- **Tier:** P2 — hygiene and impact amplifier
- **Course:** S06-21 (install only necessary software), Lab 2.1 (run as root); moved from CFG-14/CFG-11/CFG-06, details `[added]`.
- **Applies when:** Dockerfiles/Containerfiles are present.
- **Look for:**
  - `FROM` by mutable tag, `latest` or no tag; release images without digest; base images from unknown publishers (EOL base → CFG-10).
  - Final stage as root or without `USER`; build tools, shells and package managers in the runtime stage (no multi-stage, no slim/distroless image); `openssh-server`, `EXPOSE 22`.
  - Missing or weak `.dockerignore` (`COPY . .` including `.git`, `.env`, tests); secrets passed via `ARG`/`ENV` instead of `RUN --mount=type=secret` (secret values → DATA-04).
  - `ADD https://`/`curl | sh` without `--checksum`/hash check; `apt-get install` piped without `SHELL ["/bin/bash", "-o", "pipefail", "-c"]`.
- **Language hints:** Dockerfile `FROM image:1.2.3@sha256:…`, `USER 10001`, `RUN --mount=type=secret,id=npm`, `ADD --checksum=sha256:…`.
- **Pass criteria:** pinned, minimal, non-root runtime images built from verified inputs without secrets in layers.
- **Verify before reporting:** the base image's default user (`node`, `python` run as root; distroless `:nonroot` does not); dev-only Dockerfiles; whether `ARG` values are secrets or plain versions.
- **Secure pattern:** multi-stage build, distroless/slim runtime with `USER nonroot`, digest-pinned bases refreshed by Dependabot `docker` ecosystem, BuildKit secret mounts.
- **Insufficient fixes / anti-patterns:** `USER app` followed by `sudo` in the entrypoint; deleting a secret in a later layer (still in history).
- **Rating hints:** secrets in image layers → High (via DATA-04); root runtime → Medium as amplifier; unpinned base → Low.
- **Fix constraints (for remediation tasks):** fix ownership of writable directories for the new user; keep image size and start command; smoke test `id` and health check.

### INFRA-13 — Cloud IAM, cluster RBAC and IaC policy hygiene

- **Classification:** K3 Security Features (least privilege) / K* Environment · STRIDE E, I, R · CWE-269, CWE-732, CWE-311, CWE-778 · OWASP A02:2025 Security Misconfiguration (A05:2021), A01:2025 Broken Access Control (A01:2021) · CIS AWS/Kubernetes benchmarks · *flaw* or *bug*
- **Tier:** P2 — needs cloud-platform knowledge
- **Course:** S06-15/16 Least Privilege (IAM bullet moved from CFG-06); cloud specifics `[added]`.
- **Applies when:** IaC or Kubernetes RBAC manifests are present.
- **Look for:**
  - IAM `"Action": "*"`/`"Resource": "*"`, `iam:PassRole` on `*`, `NotAction`, resource policies with `"Principal": "*"` and no condition; GCP `roles/owner|editor` for service accounts; Azure Owner/Contributor at subscription scope.
  - Kubernetes RBAC `verbs`/`resources: ["*"]`, app service accounts that can read `secrets` or `create pods`, `cluster-admin` bindings, default `automountServiceAccountToken`.
  - IMDSv1 (`http_tokens = "optional"`) or `http_put_response_hop_limit` > 1 for container hosts (SSRF → credentials; app-side SSRF → FILE).
  - Encryption, versioning, audit logs (CloudTrail, VPC flow logs) or deletion protection disabled.
  - IaC supply chain: no `.terraform.lock.hcl`, modules/providers unpinned (`?ref=main`, no `version`), local or unencrypted remote state (state contents → DATA-04).
- **Language hints:** Terraform `aws_iam_policy_document`, `aws_instance.metadata_options`, `required_providers { version = "~> 5.0" }` · k8s `ClusterRoleBinding`, `ServiceAccount.automountServiceAccountToken: false` · CloudFormation `AWS::IAM::Policy`.
- **Pass criteria:** least-privilege roles and service accounts, IMDSv2 with hop limit 1, encryption and logging on, pinned providers and modules, protected and encrypted state.
- **Verify before reporting:** organisation-level guardrails (SCPs, policies) live elsewhere → assumption; wildcard actions restricted by tight resource and condition blocks may be acceptable.
- **Secure pattern:** scoped actions/resources per workload, IRSA/Workload Identity per service account, `metadata_options { http_tokens = "required" }`, S3 backend with encryption and locking.
- **Insufficient fixes / anti-patterns:** "it's only the dev account"; relying on naming conventions instead of policies.
- **Rating hints:** `*:*` on an internet-facing workload role → High; app SA reading all cluster secrets → High; IMDSv1 → Medium (amplifier for SSRF); missing lock file → Low.
- **Fix constraints (for remediation tasks):** derive the needed permissions from access logs or code before narrowing; plan/apply in a staging account first.

### INFRA-14 — Auth proxy: identity-header stripping, route coverage, control-plane exposure

- **Classification:** K3 Security Features (authentication) / K2 API Abuse (wrong trust assumptions) · STRIDE S, E · CWE-290, CWE-348, CWE-306 · OWASP A07:2025 Authentication Failures (A07:2021), A01:2025 Broken Access Control (A01:2021) · *flaw* or *bug*
- **Tier:** P1 — a spoofed header is a full auth bypass; only a few files to read
- **Course:** Lab 8 Ch4: the WAF's pre-authentication trusted backend-set cookies, CRLF injection forged them → admin; L03/s11 (K2) wrong security assumptions. Proxy specifics `[added]` (CVE-2026-30851, CVE-2026-52845 Caddy; CVE-2026-54763 Traefik).
- **Applies when:** a reverse proxy, ingress or gateway authenticates users and passes identity to backends via headers (forward auth, `auth_request`, oauth2-proxy, ext_authz, platform SSO headers).
- **Look for:**
  - Caddy `forward_auth … copy_headers`, nginx `auth_request` + `auth_request_set`, Traefik `authResponseHeaders`, oauth2-proxy `--pass-user-headers`, Envoy `ext_authz`: every client copy of each identity header (`X-*-User|Email|Name|Role|Scopes`, `Remote-User`) must be deleted on every route, even when the auth response omits the header (Caddy 2.10.0–<2.11.2 passes it through; add an explicit `request_header -X-…`).
  - Underscore and case variants: nginx `underscores_in_headers on`, FastCGI/WSGI/CGI backends that map `X_User` and `X-User` to the same `HTTP_X_USER`, unpatched Traefik (< 2.11.51 / 3.6.22 / 3.7.6) or Caddy versions.
  - Auth-bypass routes: matchers or `handle` blocks ordered before auth, over-broad exclusions (`/healthz*`, `/public*`, `/api/*`), upgrade/WebSocket paths, a default server or alternate hosts reaching the backend, backend ports also published (→ INFRA-11).
  - Control planes exposed: Caddy `admin` off localhost, Traefik `api.insecure=true` or unauthenticated dashboard, HAProxy `stats` without auth, Envoy admin on `0.0.0.0`.
- **Language hints:** Caddy `request_header -X-Auth-User` before `forward_auth` · nginx `proxy_set_header X-User $auth_user;` in every `location` · Traefik `forwardAuth.authResponseHeaders` + `headers.customRequestHeaders` with empty values · HAProxy `http-request del-header`.
- **Pass criteria:** only the proxy sets identity headers, on every route that reaches the backend; variants are rejected or stripped; backends are not reachable directly; control planes are local-only or authenticated.
- **Verify before reporting:** trace each route/host to the backend; check whether the backend also verifies a signed assertion (then lower); the proxy may be configured in another repo (platform) → `not_verified` + open question; the app's use of the headers → AUTHN-08.
- **Secure pattern:** strip all identity headers (and underscore variants) at the edge first, then set them from the auth response; backends bound to an internal network only; signed identity tokens (JWT from the proxy) verified by the backend.
- **Insufficient fixes / anti-patterns:** stripping only on the protected routes; relying on the auth service always returning every header; "the backend is internal".
- **Rating hints:** client-supplied identity header reaches the backend on any route → Critical; bypass only via an unpatched proxy version → High; exposed control plane → High (config rewrite).
- **Fix constraints (for remediation tasks):** keep public routes (health, static assets) working; regression test: request with forged `X-…-User`, `X_…_User` and case variants on every host → ignored or rejected.

### INFRA-15 — Reverse-proxy and ingress hygiene

- **Classification:** K* Environment · STRIDE I, T, D · CWE-22, CWE-918, CWE-348, CWE-400 · OWASP A02:2025 Security Misconfiguration (A05:2021), A01:2025 Broken Access Control (A01:2021, incl. A10:2021 SSRF) · *bug*
- **Tier:** P2 — needs proxy-specific knowledge
- **Course:** S06-8/9 harden hidden components; CFG-08 perimeter view (proxy part moved here); details `[added]`.
- **Applies when:** reverse-proxy or ingress configuration is present.
- **Look for:**
  - nginx `location /x { alias /dir/; }` with mismatched trailing slashes (off-by-slash traversal); `proxy_pass` built from variables or `$http_*` (SSRF); dotfiles served (`/.git`, `/.env`).
  - `X-Forwarded-*`/`Forwarded` not overwritten at the edge, `real_ip` trusting `0.0.0.0/0` (app-side trust → CFG-08).
  - Host routing: no default server rejecting unknown `Host`, wildcard hosts sending to internal apps.
  - No limits: `client_max_body_size 0`, missing timeouts, no rate limit on auth routes; ingress annotations with `configuration-snippet` (CVE-2025-1974 class, ingress-nginx).
- **Language hints:** nginx `alias`, `proxy_pass http://$host`, `set_real_ip_from`, `server_name _;` with `return 444` · Caddy `reverse_proxy {http.request.header.X}` · Traefik `Host()` rules.
- **Pass criteria:** path mapping is exact, upstreams are fixed, forwarded headers are rewritten at the edge, unknown hosts are rejected, size/time/rate limits are set.
- **Verify before reporting:** whether the aliased directory contains anything sensitive one level up; whether variable upstreams are restricted by `map`/allowlist.
- **Secure pattern:** `location /x/ { alias /dir/; }`, fixed upstream blocks, `proxy_set_header X-Forwarded-For $remote_addr`, default server `return 444`, explicit limits.
- **Insufficient fixes / anti-patterns:** blocking `..` with a regex; relying on the app to reject unknown hosts.
- **Rating hints:** alias traversal exposing source or secrets → High; variable `proxy_pass` → High (SSRF to internal services); missing limits → Low–Medium.
- **Fix constraints (for remediation tasks):** keep existing URL paths; test traversal (`/x../`) and unknown `Host` headers after the change.

### INFRA-16 — Workload hardening (PSS Restricted, compose and systemd equivalents)

- **Classification:** K3 Security Features (least privilege, defense in depth) · STRIDE E, D · CWE-250, CWE-693 · OWASP A02:2025 Security Misconfiguration (A05:2021) · Kubernetes PSS Restricted · OWASP Docker Security Cheat Sheet · *bug*
- **Tier:** P2 — defense in depth that limits the blast radius
- **Course:** Lab 8 Ch2 infrastructure fix: "run app as non-root in a locked-down container with read-only FS; egress filtering; seccomp/AppArmor"; S06-8/9, S06-15/16 (restricted part moved from CFG-06).
- **Applies when:** compose, Kubernetes manifests or systemd units for services are present.
- **Look for:**
  - Kubernetes: no `runAsNonRoot: true`, `allowPrivilegeEscalation` not `false`, `seccompProfile` not `RuntimeDefault`/`Localhost`, `capabilities.drop` lacking `ALL`, non-allowed volume types, no `readOnlyRootFilesystem: true`, no resource limits, namespaces without `pod-security.kubernetes.io/enforce: restricted` (or `baseline`).
  - Compose: no `security_opt: ["no-new-privileges:true"]`, no `read_only: true` + `tmpfs`, no `cap_drop: [ALL]`, no `mem_limit`/`pids_limit`/`deploy.resources.limits`, `user:` unset where the image defaults to root.
  - systemd: missing `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=`, `PrivateTmp=yes`, `CapabilityBoundingSet=`.
- **Language hints:** k8s `securityContext` (pod and container) · compose `security_opt`, `read_only`, `cap_drop`, `pids_limit` · systemd `[Service]` sandboxing directives.
- **Pass criteria:** workloads meet PSS Restricted or the compose/systemd equivalent; exceptions are documented and minimal.
- **Verify before reporting:** admission policies (Kyverno, Gatekeeper, PSA) may enforce defaults outside the repo → assumption; some images need writable paths (add `tmpfs` rather than failing).
- **Secure pattern:** `securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}`; compose `read_only: true`, `security_opt: ["no-new-privileges:true"]`, `cap_drop: [ALL]`.
- **Insufficient fixes / anti-patterns:** hardening only the main container, not sidecars and init containers.
- **Rating hints:** standalone Low–Medium; raise as amplifier when the workload has a code-execution finding.
- **Fix constraints (for remediation tasks):** add `tmpfs`/volumes for writable paths; test start, health check and normal operation with read-only root.

### INFRA-17 — Release integrity: provenance, signing, SBOM, trusted publishing

- **Classification:** K* Environment (supply chain) · STRIDE T, R · CWE-345, CWE-494 · OWASP A03:2025 Software Supply Chain Failures (A06:2021), A08:2025 (A08:2021) · SLSA Build L1-L3 · Scorecard Signed-Releases/SBOM/Packaging · MASWE-0075 · *flaw* `[added]`
- **Tier:** P3 — provenance hardening; expensive for lower likelihood
- **Course:** `[added]`; L01 SolarWinds (build compromise) as the motivating case.
- **Applies when:** the repo publishes packages, images, binaries or mobile apps.
- **Look for:**
  - Publishing with long-lived tokens (`NPM_TOKEN`, `TWINE_PASSWORD`, registry passwords) instead of trusted publishing (OIDC, `id-token: write` on the publish job only).
  - No provenance or attestation (`actions/attest-build-provenance`, `npm publish --provenance`, `slsa-github-generator`, buildx `--provenance`/`--sbom`) and no signatures (`cosign sign`, sigstore).
  - No SBOM generation (CycloneDX/SPDX via syft, cdxgen, `docker buildx --sbom`) for shipped artifacts.
  - Consumers that do not verify (`npm audit signatures`, `cosign verify`, `gh attestation verify`); releases built from unprotected refs; non-reproducible builds (timestamps, unpinned toolchains).
- **Language hints:** GitHub `pypa/gh-action-pypi-publish` with `id-token: write` · npm `--provenance` · `sigstore/cosign-installer` · `anchore/sbom-action`.
- **Pass criteria:** releases come from protected refs on hosted CI with signed provenance and an SBOM; publishing uses short-lived federated credentials; deploy pipelines verify signatures.
- **Verify before reporting:** registry trusted-publisher configuration is outside the repo → assumption; internal-only artifacts may need less.
- **Secure pattern:** trusted publishing, `actions/attest-build-provenance`, cosign keyless signing, SBOM attached to the release, verification in deploy.
- **Insufficient fixes / anti-patterns:** checksums published next to the artifact on the same server; signing with a key stored as a CI secret readable by all jobs.
- **Rating hints:** long-lived publish token in a job that also runs untrusted code → High (via INFRA-04); missing provenance/SBOM alone → Low.
- **Fix constraints (for remediation tasks):** keep release automation; introduce trusted publishing before revoking tokens.

### INFRA-18 — Developer-environment auto-execution and agent tool configs

- **Classification:** K* Environment (supply chain) · STRIDE T, E · CWE-829, CWE-506 · OWASP A03:2025 Software Supply Chain Failures (A06:2021) · *flaw* `[added]`
- **Tier:** P3 — targets developers and needs a malicious change upstream
- **Course:** `[added]` (Contagious Interview campaign 2025-26; A03:2025 change management of IDE and dev tooling).
- **Applies when:** IDE, devcontainer, git-hook, direnv or AI-agent/MCP configuration is committed.
- **Look for:**
  - `.vscode/tasks.json` with `"runOptions": {"runOn": "folderOpen"}`; `.vscode/settings.json` pointing interpreters or terminals at repo scripts; recommended extensions from unknown publishers.
  - `.devcontainer/devcontainer.json` `postCreateCommand`/`initializeCommand` fetching remote scripts, `--privileged` or docker.sock in `runArgs`/`mounts`.
  - Git hook managers (husky, lefthook, pre-commit) running network installs; `.envrc` (direnv) executing code.
  - Agent/MCP configs (`.mcp.json`, `.cursor/`, `.claude/settings.json`, `.vscode/mcp.json`) that start servers via `npx -y pkg@latest`/`uvx pkg` unpinned, pass tokens in `env`, or grant broad shell permissions or auto-run hooks.
- **Language hints:** JSON `"runOn": "folderOpen"` · devcontainer `initializeCommand` (runs on the host) · `.pre-commit-config.yaml` `rev:` pins · `.mcp.json` `"command": "npx", "args": ["-y", "pkg@1.2.3"]`.
- **Pass criteria:** nothing runs automatically on open or clone; dev tooling and MCP servers are pinned; agent permissions are narrow; no tokens in committed configs.
- **Verify before reporting:** VS Code workspace trust prompts reduce but do not remove the risk; `initializeCommand` runs on the host, not in the container.
- **Secure pattern:** manual tasks only, pinned hook revisions, pinned MCP server versions, permissions in user-level (not repo) settings.
- **Insufficient fixes / anti-patterns:** relying on developers to read configs before opening a folder.
- **Rating hints:** folder-open task downloading and running remote code → High (developer machine compromise); unpinned MCP server → Low–Medium.
- **Fix constraints (for remediation tasks):** keep developer onboarding steps as documented manual commands; pin versions without changing behaviour.
