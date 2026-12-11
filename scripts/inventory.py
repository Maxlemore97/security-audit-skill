#!/usr/bin/env python3
"""Deterministic project inventory for the security-audit skill.

Usage:  python3 inventory.py <target_dir> --out <run_dir>/inventory.json [--exclude glob ...]

Collects: languages (files/LOC per language), build manifests, detected
frameworks, config/deployment/CI files, convention & doc files, test dirs,
potential secret files, git metadata, size class. Read-only. Stdlib only.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

LANG_BY_EXT = {
    ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala", ".groovy": "Groovy",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".vue": "Vue", ".svelte": "Svelte", ".astro": "Astro",
    ".py": "Python", ".pyw": "Python", ".ipynb": "Jupyter",
    ".c": "C", ".h": "C/C++ Header", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++",
    ".m": "Objective-C", ".mm": "Objective-C++",
    ".go": "Go", ".rs": "Rust", ".swift": "Swift", ".dart": "Dart", ".zig": "Zig",
    ".php": "PHP", ".rb": "Ruby", ".erb": "Ruby (ERB)", ".cs": "C#", ".fs": "F#", ".vb": "VB.NET",
    ".cshtml": "Razor", ".razor": "Razor", ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang",
    ".lua": "Lua", ".pl": "Perl", ".pm": "Perl", ".r": "R", ".jl": "Julia", ".hs": "Haskell",
    ".clj": "Clojure", ".sol": "Solidity", ".asm": "Assembly", ".s": "Assembly",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell", ".bat": "Batch", ".cmd": "Batch",
    ".sql": "SQL", ".html": "HTML", ".htm": "HTML", ".jsp": "JSP", ".jspx": "JSP", ".ftl": "FreeMarker",
    ".vm": "Velocity", ".hbs": "Handlebars", ".ejs": "EJS", ".pug": "Pug", ".twig": "Twig",
    ".jinja": "Jinja", ".j2": "Jinja", ".liquid": "Liquid",
    ".css": "CSS", ".scss": "SCSS", ".tf": "Terraform", ".hcl": "HCL", ".proto": "Protobuf",
    ".graphql": "GraphQL", ".gql": "GraphQL",
}
NON_CODE = {"CSS", "SCSS", "HTML", "SQL", "Protobuf", "GraphQL", "Jupyter"}

DEFAULT_EXCLUDES = [
    ".git", "node_modules", "bower_components", "vendor", "dist", "build", "out", "target", ".gradle",
    ".mvn", ".idea", ".vscode", "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache",
    ".pytest_cache", ".next", ".nuxt", ".svelte-kit", ".angular", "coverage", ".terraform",
    "Pods", "DerivedData", "bin", "obj", ".dart_tool", "security-audit", ".security-audit-runs",
]

MANIFESTS = {
    "package.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn", "package-lock.json": "npm-lock",
    "bun.lockb": "bun", "deno.json": "deno",
    "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle", "settings.gradle": "gradle",
    "requirements.txt": "pip", "pyproject.toml": "python", "Pipfile": "pipenv", "setup.py": "setuptools",
    "setup.cfg": "setuptools", "poetry.lock": "poetry", "uv.lock": "uv",
    "go.mod": "go", "Cargo.toml": "cargo", "composer.json": "composer", "Gemfile": "bundler",
    "mix.exs": "mix", "pubspec.yaml": "dart", "Package.swift": "swiftpm", "Podfile": "cocoapods",
    "CMakeLists.txt": "cmake", "Makefile": "make", "meson.build": "meson", "configure.ac": "autotools",
    "conanfile.txt": "conan", "vcpkg.json": "vcpkg", "build.sbt": "sbt", "deps.edn": "clojure",
}
MANIFEST_GLOBS = {"*.csproj": "dotnet", "*.sln": "dotnet", "*.fsproj": "dotnet", "*.vcxproj": "msbuild",
                  "requirements*.txt": "pip", "*.gemspec": "gem", "*.cabal": "cabal"}

FRAMEWORK_HINTS = [
    # (regex on manifest/config text, framework name)
    (r"spring-boot", "Spring Boot"), (r"spring-security", "Spring Security"), (r"spring-webmvc|spring-web\b", "Spring MVC"),
    (r"thymeleaf", "Thymeleaf"), (r"jakarta\.ee|javax\.servlet|jakarta\.servlet", "Jakarta EE / Servlet"),
    (r"quarkus", "Quarkus"), (r"micronaut", "Micronaut"), (r"hibernate", "Hibernate/JPA"), (r"jjwt|java-jwt|nimbus-jose", "JWT (Java)"),
    (r"\"express\"", "Express"), (r"\"@nestjs/core\"", "NestJS"), (r"\"next\"", "Next.js"), (r"\"nuxt\"", "Nuxt"),
    (r"\"react\"", "React"), (r"\"@angular/core\"", "Angular"), (r"\"vue\"", "Vue"), (r"\"svelte\"", "Svelte"),
    (r"\"fastify\"", "Fastify"), (r"\"koa\"", "Koa"), (r"\"hapi\"|@hapi/hapi", "hapi"), (r"\"electron\"", "Electron"),
    (r"\"jsonwebtoken\"|\"jose\"", "JWT (Node)"), (r"\"helmet\"", "helmet"), (r"\"dompurify\"", "DOMPurify"),
    (r"\"mongoose\"|\"mongodb\"", "MongoDB"), (r"\"sequelize\"|\"typeorm\"|\"prisma\"|\"knex\"|\"drizzle-orm\"", "JS ORM/Query builder"),
    (r"(?i)\bdjango\b", "Django"), (r"(?i)\bflask\b", "Flask"), (r"(?i)\bfastapi\b", "FastAPI"), (r"(?i)sqlalchemy", "SQLAlchemy"),
    (r"(?i)pyjwt|python-jose", "JWT (Python)"), (r"(?i)\bjinja2\b", "Jinja2"), (r"(?i)\bstarlette\b", "Starlette"),
    (r"gin-gonic/gin", "Gin"), (r"labstack/echo", "Echo"), (r"gofiber/fiber", "Fiber"), (r"go-chi/chi", "chi"), (r"gorilla/mux", "gorilla/mux"),
    (r"actix-web", "Actix Web"), (r"\baxum\b", "Axum"), (r"\brocket\b", "Rocket"), (r"\bdiesel\b|\bsqlx\b", "Rust SQL"),
    (r"laravel/framework", "Laravel"), (r"symfony/", "Symfony"), (r"wordpress", "WordPress"),
    (r"(?i)\brails\b", "Ruby on Rails"), (r"(?i)\bsinatra\b", "Sinatra"),
    (r"Microsoft\.AspNetCore", "ASP.NET Core"), (r"EntityFramework", "Entity Framework"),
    (r"(?i)phoenix", "Phoenix"), (r"(?i)flutter", "Flutter"),
]

CONFIG_PATTERNS = [
    "Dockerfile*", "*.dockerfile", "docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml",
    "*.tf", "*.tfvars", "Chart.yaml", "values*.yaml", "kustomization.yaml", "Procfile", "app.yaml", "serverless.yml",
    "nginx*.conf", "*.nginx", "httpd.conf", ".htaccess", "web.config", "Caddyfile",
    "application*.properties", "application*.yml", "application*.yaml", "bootstrap*.yml", "persistence.xml", "web.xml",
    "settings.py", "settings_*.py", "appsettings*.json", "config*.json", "config*.yml", "config*.yaml", "*.ini", "*.toml",
    ".env", ".env.*", "*.env", "firebase.json", "vercel.json", "netlify.toml", "next.config.*", "vite.config.*",
    "webpack.config.*", "angular.json", "nuxt.config.*", "tsconfig*.json", "AndroidManifest.xml", "Info.plist",
    "*.entitlements", "security.txt",
]
CI_PATTERNS = [".github/workflows/*", ".gitlab-ci.yml", "Jenkinsfile", ".circleci/*", "azure-pipelines.yml",
               "bitbucket-pipelines.yml", ".travis.yml", ".drone.yml", ".github/dependabot.yml", "renovate.json"]
CONVENTION_FILES = [
    "CLAUDE.md", "AGENTS.md", ".claude/CLAUDE.md", "CONTRIBUTING.md", "README*", "SECURITY.md", "CODEOWNERS",
    ".editorconfig", ".eslintrc*", "eslint.config.*", ".prettierrc*", "prettier.config.*", "biome.json",
    ".stylelintrc*", "ruff.toml", ".ruff.toml", ".flake8", "mypy.ini", ".pylintrc", "tox.ini", ".pre-commit-config.yaml",
    ".golangci.yml", ".golangci.yaml", "checkstyle*.xml", "pmd*.xml", "spotbugs*.xml", ".clang-format", ".clang-tidy",
    "rustfmt.toml", "clippy.toml", ".rubocop.yml", "phpcs.xml*", "phpstan.neon*", "psalm.xml", ".semgrep.yml",
    ".semgrep/*", "sonar-project.properties", ".snyk", "Directory.Build.props", ".swiftlint.yml",
]
SECRET_FILE_PATTERNS = ["*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa*", "id_dsa*", "id_ecdsa*",
                        "id_ed25519*", "*.ovpn", ".npmrc", ".pypirc", ".netrc", "credentials*", "*secret*", "*.kdbx",
                        "*.tfstate", "*.tfstate.backup", ".env", ".env.*", "*.env"]
TEST_DIR_RE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|test_?data|src/test|e2e|integration[-_]tests?)(/|$)", re.I)


def run(cmd, cwd):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def list_files(root, extra_excludes):
    root = Path(root)
    excludes = set(DEFAULT_EXCLUDES)
    files = []
    git_files = run(["git", "ls-files", "-co", "--exclude-standard"], root)
    if git_files:
        # .gitignore already removes build output; only drop vendored third-party code.
        git_excludes = {"node_modules", "bower_components", "vendor", "third_party", "security-audit"}
        for rel in git_files.splitlines():
            parts = rel.split("/")
            if any(p in git_excludes for p in parts[:-1]):
                continue
            files.append(rel)
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in excludes and not d.startswith(".git")]
            for fn in filenames:
                files.append(os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/"))
    if extra_excludes:
        files = [f for f in files if not any(fnmatch.fnmatch(f, g) for g in extra_excludes)]
    return sorted(set(files))


def blob_hash(path):
    """Git blob id of the file content, also for snapshots and non-git trees.

    Hashing the content instead of asking git makes snapshot, working tree and later runs
    comparable: a file counts as unchanged exactly when its bytes are unchanged.
    """
    try:
        data = Path(path).read_bytes()
    except Exception:  # noqa: BLE001
        return None
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def count_loc(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read(4_000_000)
        if b"\x00" in data[:8000]:
            return 0
        return sum(1 for line in data.splitlines() if line.strip())
    except Exception:  # noqa: BLE001
        return 0


def match_any(rel, patterns):
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p) for p in patterns)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out", required=True)
    ap.add_argument("--exclude", action="append", default=[], help="glob relative to target (repeatable)")
    ap.add_argument("--repo", default=None, help="git repository for commit/branch info when target is a snapshot")
    ap.add_argument("--commit", default=None, help="audited commit (the snapshot's), overrides HEAD")
    ap.add_argument("--files-out", default=None, help="write per-file list with git blob hashes (scope, ledger, partitions)")
    args = ap.parse_args()
    root = Path(args.target).resolve()
    repo = Path(args.repo).resolve() if args.repo else root
    files = list_files(root, args.exclude)
    file_rows = []

    lang_files, lang_loc = Counter(), Counter()
    top_dirs = defaultdict(Counter)
    manifests, configs, ci, conventions, secret_files, test_dirs = [], [], [], [], [], set()
    minified = 0
    for rel in files:
        p = root / rel
        ext = p.suffix.lower()
        name = p.name
        lang = LANG_BY_EXT.get(ext)
        if name in ("Dockerfile",) or name.startswith("Dockerfile"):
            lang = "Dockerfile"
        if lang:
            if ext in (".js", ".css") and (".min." in name):
                minified += 1
                continue
            loc = count_loc(p)
            file_rows.append({"path": rel, "lang": lang, "loc": loc, "code": lang not in NON_CODE})
            lang_files[lang] += 1
            lang_loc[lang] += loc
            top = rel.split("/", 1)[0] if "/" in rel else "."
            top_dirs[top][lang] += loc
        if not lang:
            file_rows.append({"path": rel, "lang": None, "loc": None, "code": False})
        if name in MANIFESTS or any(fnmatch.fnmatch(name, g) for g in MANIFEST_GLOBS):
            manifests.append(rel)
        if match_any(rel, CONFIG_PATTERNS):
            configs.append(rel)
        if match_any(rel, CI_PATTERNS):
            ci.append(rel)
        if match_any(rel, CONVENTION_FILES):
            conventions.append(rel)
        if match_any(rel, SECRET_FILE_PATTERNS) and not rel.endswith((".md", ".example", ".sample", ".template")):
            secret_files.append(rel)
        m = TEST_DIR_RE.search(rel)
        if m:
            test_dirs.add(rel[: m.end(2)])

    # framework detection from manifests (bounded read)
    frameworks = set()
    for rel in manifests[:200]:
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")[:400_000]
        except Exception:  # noqa: BLE001
            continue
        for rx, fw in FRAMEWORK_HINTS:
            if re.search(rx, text):
                frameworks.add(fw)

    code_loc = sum(v for k, v in lang_loc.items() if k not in NON_CODE)
    code_files = sum(v for k, v in lang_files.items() if k not in NON_CODE)
    size_class = "small" if code_loc < 20_000 else "medium" if code_loc < 150_000 else "large"

    git = {}
    if (repo / ".git").exists() or run(["git", "rev-parse", "--is-inside-work-tree"], repo) == "true":
        rev = args.commit or "HEAD"
        git = {
            "commit": run(["git", "rev-parse", rev], repo),
            "branch": run(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo),
            "dirty": bool(run(["git", "status", "--porcelain"], repo)),
            "last_commit_date": run(["git", "log", "-1", "--format=%cI", rev], repo),
            "commit_count": run(["git", "rev-list", "--count", rev], repo),
        }

    inv = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": str(root),
        "project_name": root.name,
        "git": git,
        "totals": {"files": len(files), "code_files": code_files, "code_loc": code_loc, "minified_skipped": minified},
        "size_class": size_class,
        "languages": [
            {"language": k, "files": lang_files[k], "loc": lang_loc[k],
             "share": round(100.0 * lang_loc[k] / max(1, sum(lang_loc.values())), 1)}
            for k, _ in lang_loc.most_common()
        ],
        "top_level_components": [
            {"path": d, "loc": sum(c.values()), "languages": [l for l, _ in c.most_common(3)]}
            for d, c in sorted(top_dirs.items(), key=lambda kv: -sum(kv[1].values()))
        ][:40],
        "manifests": manifests,
        "frameworks_detected": sorted(frameworks),
        "config_files": configs[:300],
        "ci_files": ci,
        "convention_files": conventions,
        "test_dirs": sorted(test_dirs)[:100],
        "potential_secret_files": secret_files[:200],
    }
    if args.files_out:
        for row in file_rows:
            row["blob"] = blob_hash(root / row["path"])
        Path(args.files_out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.files_out, "w", encoding="utf-8") as fh:
            json.dump({"commit": git.get("commit"), "files": file_rows}, fh, indent=1, ensure_ascii=False)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(inv, fh, indent=2, ensure_ascii=False)

    # human summary
    print("Project: %s  (%s, %d code files, %d LOC)" % (inv["project_name"], size_class, code_files, code_loc))
    print("Languages: " + ", ".join("%s %s%%" % (l["language"], l["share"]) for l in inv["languages"][:8]))
    print("Frameworks: " + (", ".join(inv["frameworks_detected"]) or "-"))
    print("Manifests: %d  Config: %d  CI: %d  Convention files: %d  Potential secret files: %d"
          % (len(manifests), len(configs), len(ci), len(conventions), len(secret_files)))
    if git:
        print("Git: %s @ %s%s" % (git.get("branch"), (git.get("commit") or "")[:10], " (dirty)" if git.get("dirty") else ""))
    print("Wrote %s" % args.out)


if __name__ == "__main__":
    sys.exit(main())
