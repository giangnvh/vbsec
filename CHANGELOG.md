<div align="center">

### 🇻🇳 [Đọc bằng Tiếng Việt → CHANGELOG.vi.md](CHANGELOG.vi.md)

</div>

---

# Changelog

All notable changes to **vbsec** are documented here.

Format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] — Unreleased

Largest rule expansion to date (21 → 32), first **LLM application security** and **Infrastructure-as-Code** coverage, plus CI-grade output (SARIF) and accuracy/triage tooling.

### Added

- **.NET / C# specialization** (`rules/languages/dotnet/`): EF Core raw SQL injection, ASP.NET Core model-binding mass assignment, Newtonsoft `TypeNameHandling` / legacy formatter deserialization, `Process.Start` command injection.
- **11 new generic rules (22–32):**
  - `22 SSTI` — server-side template injection → RCE (`render_template_string`, `_.template`, Handlebars/Twig/Freemarker/ERB)
  - `23 NOSQL-INJECTION` — Mongo operator/`$where` injection (now a first-class generic rule, not just the TS overlay)
  - `24 OPEN-REDIRECT` — unvalidated redirect → phishing / OAuth code-token theft, incl. `//`, `@`, subdomain bypasses
  - `25 XXE` — XML external entity → file read / SSRF / billion-laughs DoS (Java/.NET/PHP/Python parsers)
  - `26 INSECURE-COOKIE` — missing `HttpOnly`/`Secure`/`SameSite`, session fixation
  - `27 SECURITY-HEADERS` — missing CSP / X-Frame-Options (clickjacking) / HSTS / `nosniff`
  - `28 WEAK-CRYPTO` — non-CSPRNG tokens, ECB/DES/RC4, static IV, non-constant-time comparison (distinct from password hashing)
  - `29 PROTOTYPE-POLLUTION` — `__proto__`/`constructor` injection via recursive merge/set (JS/TS)
  - `30 PROMPT-INJECTION` — **OWASP LLM01**; direct + indirect (RAG) prompt injection
  - `31 INSECURE-LLM-OUTPUT` — **OWASP LLM02**; LLM output into `eval`/SQL/HTML sinks → RCE/SQLi/XSS
  - `32 IAC-MISCONFIG` — Dockerfile root/`:latest`, `docker.sock` mount, public S3, `0.0.0.0/0`, GitHub Actions `pull_request_target` RCE
- **SARIF 2.1.0 output** — `vbsec-reports/scan-<ts>.sarif` for GitHub Code Scanning / GitLab / IDE ingestion (disable with `--no-sarif`).
- **Per-finding `confidence`** (`high`/`medium`/`low`) reported independently of `severity`, with `col_confidence` i18n labels.
- **`.vbsecignore` suppression** — ignore accepted findings by `RULE`, `path/glob:RULE`, or `file:line:RULE`; reported as `suppressed` count, excluded from Markdown/SARIF/verdict.
- **Cross-chunk taint stitching** (LARGE mode) — shared entry-point/symbol index + `TAINTED_EXPORTS`/`EXTERNAL_SINKS` reporting + a reconcile step so source→sink flows that span chunk boundaries are no longer silently missed.

### Changed

- **`OUTDATED-DEPENDENCY`** now instructs the agent to **run real scanners** (`osv-scanner`, `npm audit`, `pip-audit`, `govulncheck`, `composer audit`) read-only as the primary source, with the static CVE list as an offline fallback.
- **`HARDCODED-SECRET`** extended with git-history scanning (pickaxe `-S`), Shannon-entropy detection for non-prefixed secrets, and client-bundle exposure (`NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` carrying server secrets); distinguishes intentionally-public publishable keys.
- **`JWT-NONE-ALGORITHM`** extended with RS256→HS256 algorithm confusion, `kid` header injection (SQLi/path traversal), `jku`/`x5u`/`jwk` key injection, and `exp` enforcement.
- All three platform `SKILL.md` (Claude Code / Codex / Antigravity), `sub-agent-prompts.md`, `large-review*.md`, `small-review.md`, `language-detection.md`, and i18n (`vi`/`en`) updated for 32 rules; rule-ID mapping table trimmed (`INSECURE-COOKIE`, `WEAK-CRYPTO`, `OPEN-REDIRECT` are now first-class).
- README (en/vi) and docs catalog (en/vi) updated to 32 rules; IaC/config files now explicitly in scope for rules 27 + 32.

### Fixed

- Documentation drift: XSS specialization corrected to `typescript` only (no python/php overlay exists); Specializations table now lists all five overlays (Go, PHP, TypeScript, Python, .NET).
- Repaired broken relative links throughout `docs/` (`../../skill/…` → `../../skills/vbs-scan-security/…`).

## [0.5.1]

### Fixed
- Run on non-git folders: default scope walks the filesystem with `find` (excluding vendored dirs) when no `.git/` is present; git-only scopes print a helpful message instead of failing.
- Installer: detect Antigravity correctly (app folder + `agy` binary); auto-create `~/.gemini/antigravity/skills/`.

## [0.5.0]

### Added
- Multi-platform support: OpenAI Codex CLI + Google Antigravity variants (sequential LARGE mode), shared rule set, `install.sh` (auto-detect) and `sync-skills.sh`.

## [0.4.0]

### Added
- Python specialization: SQLAlchemy `text()` + Django `.raw`/`.extra` SQLi, `pickle`/`yaml.load` RCE, `subprocess shell=True`, Werkzeug/Flask/Django debug, mass assignment, PyJWT algorithm allowlist, Flask/Django/FastAPI CSRF + CORS.

## [0.3.0]

### Changed
- Default scope changed to full-repo (`all`); persistent reports saved to `vbsec-reports/`; verbose per-finding explanations (why dangerous, attack scenario, before/after) for CRITICAL/HIGH.

## [0.2.0]

### Added
- TypeScript/JavaScript specialization: Sequelize/Prisma/Mongoose SQL+NoSQL, React/Vue/Angular XSS, Express/NestJS/Next.js mass assignment / SSRF / CSRF / CORS, js-yaml deserialization, `child_process` injection, JWT none/algorithm confusion.

## [0.1.0]

### Added
- Initial release: 21 generic cross-language rules, Go + PHP specialization, L1–L4 data-flow reasoning, SMALL/LARGE size-aware routing, bilingual (vi/en) reports with canonical-EN JSON summary.

[0.6.0]: https://github.com/giangnvh/vbsec
[0.5.1]: https://github.com/giangnvh/vbsec
[0.5.0]: https://github.com/giangnvh/vbsec
[0.4.0]: https://github.com/giangnvh/vbsec
[0.3.0]: https://github.com/giangnvh/vbsec
[0.2.0]: https://github.com/giangnvh/vbsec
[0.1.0]: https://github.com/giangnvh/vbsec
