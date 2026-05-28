---
id: SECURITY-HEADERS
severity_max: MEDIUM
applies_to: all
---

# Missing Security Headers

## Intent

App phục vụ HTML cho browser nhưng thiếu các HTTP response header phòng thủ:
- **`Content-Security-Policy`** — phòng tuyến cuối chống XSS (giới hạn nguồn script). Thiếu = mọi XSS khai thác trọn vẹn.
- **`X-Frame-Options` / CSP `frame-ancestors`** — chống **clickjacking** (nhúng site vào iframe lừa click).
- **`Strict-Transport-Security` (HSTS)** — buộc HTTPS, chống SSL strip / downgrade.
- **`X-Content-Type-Options: nosniff`** — chống MIME sniffing → XSS qua file upload.
- **`Referrer-Policy`** — tránh rò rỉ URL nhạy cảm qua Referer.

Đây là defense-in-depth (severity tối đa MEDIUM) nhưng cực phổ biến trong vibe code vì không framework nào tự bật đủ.

## Khi nào MEDIUM

- App phục vụ HTML cho browser, thiếu `CSP` và/hoặc `X-Frame-Options` (clickjacking khả thi)
- Site HTTPS công khai thiếu `HSTS`
- Có form upload/render mà thiếu `nosniff`

## Khi nào LOW (giảm cấp)

- API thuần JSON (không render HTML) — clickjacking/CSP ít liên quan, nhưng vẫn nên có `nosniff` + tắt cache nhạy cảm
- App nội bộ sau VPN
- Chỉ thiếu 1 header phụ (Referrer-Policy)

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Xác định loại app**: có serve HTML cho browser không? (có view/template/SSR) → headers quan trọng. API JSON-only → giảm cấp.
2. **Grep** middleware/headers: `helmet`, `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `SECURE_HSTS`, `Talisman`, `secure_headers`
3. **Read** cấu hình: header được set toàn cục chưa? CSP có `unsafe-inline`/`unsafe-eval` (gần như vô hiệu) không?
4. **Đừng flag** nếu đã có middleware bao phủ (helmet/Talisman/SecurityMiddleware) với policy hợp lý.
5. Flag MEDIUM khi app HTML thiếu CSP/X-Frame-Options; cờ riêng nếu CSP có `unsafe-inline` (gần như không bảo vệ)

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Node.js
```
require\(['"]helmet['"]\)|from\s+['"]helmet['"]   # CÓ helmet = tốt
res\.setHeader\s*\(\s*["']Content-Security-Policy
res\.setHeader\s*\(\s*["']X-Frame-Options
# Cờ ĐỎ: app Express serve HTML nhưng KHÔNG thấy helmet / CSP
```

### Python (Django / Flask)
```
SECURE_HSTS_SECONDS|SECURE_CONTENT_TYPE_NOSNIFF|X_FRAME_OPTIONS
django\.middleware\.security\.SecurityMiddleware
flask_talisman|Talisman\(
@app\.after_request                              # nơi thường set header thủ công
```

### PHP / Go / nginx
```
header\s*\(\s*["']Content-Security-Policy
header\s*\(\s*["']X-Frame-Options
w\.Header\(\)\.Set\(\s*"Content-Security-Policy"
add_header\s+Content-Security-Policy            # nginx conf
```

## Examples

### MEDIUM — flag

```javascript
// Express serve HTML, không helmet/CSP
const app = express();
app.set("view engine", "ejs");
app.get("/", (req, res) => res.render("home"));   // không có security header nào
```

```python
# Django — tắt/thiếu hardening
MIDDLEWARE = [ ... ]   # thiếu SecurityMiddleware hoặc:
SECURE_HSTS_SECONDS = 0
SECURE_CONTENT_TYPE_NOSNIFF = False
X_FRAME_OPTIONS = "ALLOWALL"
```

```javascript
// CSP có unsafe-inline — gần như vô hiệu chống XSS
res.setHeader("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'");
```

### NOT critical — không flag (hoặc downgrade)

```javascript
// helmet bật mặc định — SAFE
const helmet = require("helmet");
app.use(helmet());   // set CSP, X-Frame-Options, HSTS, nosniff...
```

```python
# Django hardening đầy đủ — SAFE
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
SECURE_SSL_REDIRECT = True
```

## Fix recommendation

1. **Node/Express**: `app.use(helmet())` — bật đồng loạt CSP, X-Frame-Options, HSTS, nosniff.
2. **Django**: bật `SecurityMiddleware` + `SECURE_HSTS_SECONDS`, `SECURE_CONTENT_TYPE_NOSNIFF=True`, `X_FRAME_OPTIONS="DENY"`, `SECURE_SSL_REDIRECT=True`.
3. **Flask**: dùng `flask-talisman`.
4. **CSP đúng cách**: tránh `unsafe-inline`/`unsafe-eval`; dùng nonce/hash cho script inline. CSP yếu = coi như không có.
5. **Clickjacking**: `X-Frame-Options: DENY` hoặc CSP `frame-ancestors 'none'`.
6. **Đặt ở reverse proxy** (nginx/Cloudflare) để áp toàn site nếu app không kiểm soát được.

## Cross-references

- Rule `03-xss`: CSP là lớp phòng thủ cuối khi XSS lọt qua
- Rule `26-insecure-cookie`: cùng nhóm hardening cấu hình HTTP
- Rule `17-verbose-error-debug-mode`: cùng họ "lộ thông tin / cấu hình production yếu"
