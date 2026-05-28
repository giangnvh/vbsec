<div align="center">

### 🇬🇧 [Read in English → CHANGELOG.md](CHANGELOG.md)

</div>

---

# Changelog

Mọi thay đổi đáng chú ý của **vbsec** được ghi tại đây.

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/); đánh version theo [Semantic Versioning](https://semver.org/lang/vi/).

## [0.6.0] — Chưa phát hành

Đợt mở rộng rule lớn nhất từ trước tới nay (21 → 32), lần đầu phủ **bảo mật ứng dụng LLM** và **Infrastructure-as-Code**, kèm output chuẩn CI (SARIF) và công cụ tăng độ chính xác / triage.

### Added (Thêm mới)

- **Chuyên sâu .NET / C#** (`rules/languages/dotnet/`): EF Core raw SQL injection, mass assignment qua model binding ASP.NET Core, deserialization Newtonsoft `TypeNameHandling` / formatter cũ, command injection `Process.Start`.
- **11 rule generic mới (22–32):**
  - `22 SSTI` — server-side template injection → RCE (`render_template_string`, `_.template`, Handlebars/Twig/Freemarker/ERB)
  - `23 NOSQL-INJECTION` — injection operator/`$where` Mongo (nay là rule generic chính thức, không chỉ overlay TS)
  - `24 OPEN-REDIRECT` — redirect không validate → phishing / đánh cắp code-token OAuth, gồm bypass `//`, `@`, subdomain
  - `25 XXE` — XML external entity → đọc file / SSRF / billion-laughs DoS (parser Java/.NET/PHP/Python)
  - `26 INSECURE-COOKIE` — thiếu `HttpOnly`/`Secure`/`SameSite`, session fixation
  - `27 SECURITY-HEADERS` — thiếu CSP / X-Frame-Options (clickjacking) / HSTS / `nosniff`
  - `28 WEAK-CRYPTO` — token không CSPRNG, ECB/DES/RC4, IV tĩnh, so sánh không constant-time (khác password hashing)
  - `29 PROTOTYPE-POLLUTION` — injection `__proto__`/`constructor` qua merge/set đệ quy (JS/TS)
  - `30 PROMPT-INJECTION` — **OWASP LLM01**; prompt injection trực tiếp + gián tiếp (RAG)
  - `31 INSECURE-LLM-OUTPUT` — **OWASP LLM02**; output LLM vào sink `eval`/SQL/HTML → RCE/SQLi/XSS
  - `32 IAC-MISCONFIG` — Dockerfile root/`:latest`, mount `docker.sock`, S3 public, `0.0.0.0/0`, GitHub Actions `pull_request_target` RCE
- **Xuất SARIF 2.1.0** — `vbsec-reports/scan-<ts>.sarif` để GitHub Code Scanning / GitLab / IDE nuốt trực tiếp (tắt bằng `--no-sarif`).
- **`confidence` cho từng finding** (`high`/`medium`/`low`), tách biệt `severity`, kèm nhãn i18n `col_confidence`.
- **Suppression `.vbsecignore`** — ẩn finding đã chấp nhận theo `RULE`, `path/glob:RULE`, hoặc `file:line:RULE`; báo số `suppressed`, loại khỏi Markdown/SARIF/verdict.
- **Stitch taint xuyên chunk** (LARGE mode) — shared symbol/entry-point index + báo cáo `TAINTED_EXPORTS`/`EXTERNAL_SINKS` + bước reconcile, để luồng source→sink bắc qua biên chunk không còn bị bỏ lọt.

### Changed (Thay đổi)

- **`OUTDATED-DEPENDENCY`** nay hướng dẫn agent **chạy scanner thật** (`osv-scanner`, `npm audit`, `pip-audit`, `govulncheck`, `composer audit`) ở chế độ read-only làm nguồn chính; list CVE tĩnh chỉ là fallback offline.
- **`HARDCODED-SECRET`** mở rộng: quét git-history (pickaxe `-S`), phát hiện theo Shannon entropy cho secret không theo prefix, và lộ secret trong bundle client (`NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` mang server secret); phân biệt publishable key cố ý public.
- **`JWT-NONE-ALGORITHM`** mở rộng: algorithm confusion RS256→HS256, `kid` header injection (SQLi/path traversal), inject key qua `jku`/`x5u`/`jwk`, và enforce `exp`.
- Cả ba `SKILL.md` (Claude Code / Codex / Antigravity), `sub-agent-prompts.md`, `large-review*.md`, `small-review.md`, `language-detection.md` và i18n (`vi`/`en`) đã cập nhật cho 32 rule; bảng mapping rule-ID đã rút gọn (`INSECURE-COOKIE`, `WEAK-CRYPTO`, `OPEN-REDIRECT` nay là rule chính thức).
- README (en/vi) và catalog docs (en/vi) cập nhật thành 32 rule; file IaC/config nay rõ ràng nằm trong phạm vi rule 27 + 32.

### Fixed (Sửa lỗi)

- Drift tài liệu: sửa specialization XSS chỉ còn `typescript` (không có overlay python/php); bảng Specialization nay liệt kê đủ năm overlay (Go, PHP, TypeScript, Python, .NET).
- Sửa các link tương đối hỏng trong `docs/` (`../../skill/…` → `../../skills/vbs-scan-security/…`).

## [0.5.1]

### Fixed
- Chạy được trên folder không có git: default scope dùng `find` (loại thư mục vendored) khi không có `.git/`; scope cần git in thông báo hướng dẫn thay vì lỗi.
- Installer: detect Antigravity đúng (app folder + binary `agy`); tự tạo `~/.gemini/antigravity/skills/`.

## [0.5.0]

### Added
- Hỗ trợ đa nền tảng: bản OpenAI Codex CLI + Google Antigravity (LARGE mode tuần tự), chung bộ rule, `install.sh` (auto-detect) và `sync-skills.sh`.

## [0.4.0]

### Added
- Chuyên sâu Python: SQLAlchemy `text()` + Django `.raw`/`.extra` SQLi, RCE `pickle`/`yaml.load`, `subprocess shell=True`, debug Werkzeug/Flask/Django, mass assignment, allowlist algorithm PyJWT, CSRF + CORS Flask/Django/FastAPI.

## [0.3.0]

### Changed
- Default scope đổi thành toàn repo (`all`); báo cáo lưu bền vào `vbsec-reports/`; giải thích verbose từng finding (tại sao nguy hiểm, kịch bản tấn công, before/after) cho CRITICAL/HIGH.

## [0.2.0]

### Added
- Chuyên sâu TypeScript/JavaScript: Sequelize/Prisma/Mongoose SQL+NoSQL, XSS React/Vue/Angular, mass assignment / SSRF / CSRF / CORS Express/NestJS/Next.js, deserialization js-yaml, injection `child_process`, JWT none/algorithm confusion.

## [0.1.0]

### Added
- Phát hành đầu tiên: 21 rule generic cross-language, chuyên sâu Go + PHP, reasoning data-flow L1–L4, routing SMALL/LARGE theo kích cỡ, báo cáo song ngữ (vi/en) với JSON summary canonical EN.

[0.6.0]: https://github.com/giangnvh/vbsec
[0.5.1]: https://github.com/giangnvh/vbsec
[0.5.0]: https://github.com/giangnvh/vbsec
[0.4.0]: https://github.com/giangnvh/vbsec
[0.3.0]: https://github.com/giangnvh/vbsec
[0.2.0]: https://github.com/giangnvh/vbsec
[0.1.0]: https://github.com/giangnvh/vbsec
