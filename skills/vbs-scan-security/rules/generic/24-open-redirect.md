---
id: OPEN-REDIRECT
severity_max: HIGH
applies_to: all
---

# Open Redirect

## Intent

Server redirect tới URL **do user kiểm soát** (L1) mà không validate đích. Attacker gửi link `https://trusted.com/login?next=https://evil.com` — user thấy domain tin cậy nên click, nhưng bị đẩy sang trang phishing giống hệt để **đánh cắp credential**. Nguy hiểm nhất: đánh cắp **OAuth `code`/token** qua `redirect_uri` lỏng, hoặc làm bàn đạp cho SSRF/chain bypass.

Vibe code dính vì AI hay làm `res.redirect(req.query.next)` cho flow "login xong quay lại trang cũ".

## Khi nào HIGH

- L1 (`req.query.url/next/return/redirect`, `$_GET['url']`, `Location` header) đưa thẳng vào redirect không allowlist
- OAuth/SSO `redirect_uri` không khớp allowlist chính xác (prefix-match lỏng cũng tính)
- Redirect dùng trong luồng auth (login/logout/reset) — impact phishing cao nhất

## Khi nào MEDIUM (giảm cấp)

- Redirect chỉ tới path nội bộ đã ép relative (loại bỏ scheme + `//`)
- Có allowlist nhưng so khớp chưa chặt (vd chỉ check `startsWith` — vẫn bypass được, note rõ)
- Không nằm trong luồng auth, ít giá trị phishing

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** sink redirect: `redirect(`, `res.redirect`, `sendRedirect`, `Location:` header, `c.Redirect`, `RedirectResponse`, `header("Location`
2. **Read**: đích redirect lấy từ đâu? L1 query/body/header?
3. **Trace** chuỗi: có normalize/validate không?
4. **Verify bypass** — validate hời hợt vẫn thủng:
   - `//evil.com` (protocol-relative) → trình duyệt coi là absolute
   - `https:evil.com`, `/\evil.com`, `/%2f/evil.com`
   - `https://trusted.com@evil.com` (userinfo), `https://trusted.com.evil.com` (subdomain trick)
   - `startsWith("https://trusted.com")` bị qua bởi `https://trusted.com.evil.com`
5. Flag khi L1 → redirect mà không có allowlist host chặt

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Node.js
```
res\.redirect\s*\(\s*req\.(query|body|params)
res\.redirect\s*\(\s*[a-zA-Z_]+\s*\)          # biến — trace nguồn
res\.set\s*\(\s*["']Location["']
res\.location\s*\(\s*req\.
```

### Python (Flask / Django / FastAPI)
```
redirect\s*\(\s*request\.(args|GET|POST|values)
redirect\s*\(\s*[a-z_]+\s*\)
RedirectResponse\s*\(\s*[a-z_]
HttpResponseRedirect\s*\(\s*request\.
```

### PHP / Go
```
header\s*\(\s*["']Location:\s*["']?\s*\.\s*\$_(GET|POST|REQUEST)
header\s*\(\s*"Location: \$_
c\.Redirect\s*\(\s*[0-9]+,\s*c\.(Query|Param)
http\.Redirect\s*\(.*r\.(URL|FormValue)
```

## Examples

### HIGH — flag

```javascript
// Express — next param không validate
app.get("/login", (req, res) => {
  if (req.user) return res.redirect(req.query.next);   // L1
  res.render("login");
});
// Exploit: /login?next=https://evil-phish.com
```

```python
# Flask — redirect tới URL user
@app.route("/go")
def go():
    return redirect(request.args.get("url"))            # L1
# Exploit: /go?url=//evil.com  (protocol-relative bypass)
```

```javascript
// OAuth redirect_uri lỏng — đánh cắp authorization code
app.get("/callback", (req, res) => {
  res.redirect(`${req.query.redirect_uri}?code=${code}`);  // L1 → token theft
});
```

### NOT critical — không flag (hoặc downgrade)

```javascript
// Allowlist host chặt — SAFE
const ALLOWED = new Set(["app.example.com"]);
const target = new URL(req.query.next, "https://app.example.com");
if (target.origin !== "https://app.example.com" && !ALLOWED.has(target.hostname)) {
  return res.redirect("/");
}
res.redirect(target.pathname + target.search);  // chỉ path nội bộ
```

```python
# Ép relative path, loại scheme + // — SAFE
nxt = request.args.get("url", "/")
if nxt.startswith("/") and not nxt.startswith("//"):
    return redirect(nxt)
return redirect("/")
```

## Fix recommendation

1. **Allowlist** domain đích, so khớp bằng `URL.origin` chính xác (KHÔNG `startsWith`):
   ```javascript
   const u = new URL(input, base);
   if (u.origin !== base) reject();
   ```
2. **Ưu tiên redirect tương đối**: chỉ chấp nhận path bắt đầu `/` và KHÔNG bắt đầu `//` hoặc `/\`.
3. **Map gián tiếp**: nhận `?next=dashboard` (key) → tra bảng `{dashboard: "/app"}`, không nhận URL trực tiếp.
4. **OAuth**: `redirect_uri` phải khớp **exact** giá trị đã đăng ký, không prefix-match.
5. Loại bỏ scheme nguy hiểm (`javascript:`, `data:`) khi đích là link click được.

## Cross-references

- Rule `09-ssrf`: open redirect server-side có thể chain thành SSRF / bypass allowlist
- Rule `14-jwt-none-algorithm` + `12-broken-access-control`: redirect_uri lỏng = đánh cắp token/code OAuth
