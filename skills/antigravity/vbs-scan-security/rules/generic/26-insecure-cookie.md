---
id: INSECURE-COOKIE
severity_max: HIGH
applies_to: all
---

# Insecure Cookie / Session Flags

## Intent

Cookie phiên/auth thiếu cờ bảo vệ:
- **Thiếu `HttpOnly`** → JS đọc được cookie → XSS đánh cắp session.
- **Thiếu `Secure`** → cookie gửi qua HTTP plaintext → sniff trên mạng.
- **Thiếu `SameSite`** → cookie tự gửi trong cross-site request → CSRF dễ hơn.
- **Session không hết hạn / không rotate sau login** → session fixation, token sống vĩnh viễn.

Vibe code dính vì `res.cookie('session', token)` / `setcookie('sid', ...)` mặc định KHÔNG có cờ nào, và AI hiếm khi thêm.

## Khi nào HIGH

- Cookie chứa **session/auth/JWT** thiếu `HttpOnly` (XSS → chiếm phiên)
- Cookie auth thiếu `Secure` trên app phục vụ HTTPS
- Session cookie thiếu `SameSite` trên endpoint thay đổi trạng thái (kết hợp `11-csrf`)
- Session ID không đổi sau khi đăng nhập (session fixation)

## Khi nào MEDIUM (giảm cấp)

- Cookie không nhạy cảm (theme, locale) thiếu cờ
- Thiếu `Secure` nhưng app chỉ chạy nội bộ HTTP (vẫn nên cảnh báo)
- `SameSite=Lax` mặc định của browser đã giảm rủi ro (nhưng vẫn nên set tường minh)

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** nơi set cookie: `set_cookie`, `res.cookie`, `setcookie`, `Set-Cookie`, `SetCookie`, session config (`express-session`, `SESSION_COOKIE_*`, `session.cookie_*`)
2. **Read**: cookie này có phải session/auth không? (tên `sid`, `session`, `token`, `jwt`, `auth`, `connect.sid`)
3. **Kiểm tra cờ**: options có `httpOnly: true`, `secure: true`, `sameSite` không?
4. **Session lifecycle**: sau `login` có regenerate session id không? Có `maxAge`/expiry hợp lý không?
5. Flag HIGH khi cookie auth thiếu `HttpOnly`/`Secure`; MEDIUM cho cookie thường

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Node.js / Express
```
res\.cookie\s*\(                              # check options thứ 3 có httpOnly/secure
session\s*\(\s*\{                             # express-session config
cookie\s*:\s*\{[^}]*secure\s*:\s*false
# Cờ ĐỎ: res.cookie('token', t)  KHÔNG có { httpOnly, secure, sameSite }
```

### Python (Flask / Django)
```
set_cookie\s*\(                              # check httponly=/secure=/samesite=
SESSION_COOKIE_HTTPONLY|SESSION_COOKIE_SECURE|SESSION_COOKIE_SAMESITE
CSRF_COOKIE_SECURE
response\.set_cookie\s*\(\s*["'][^"']*["']\s*,  # thiếu kwargs cờ
```

### PHP
```
setcookie\s*\(                              # tham số httponly/secure (vị trí 6,7 hoặc options array)
session\.cookie_httponly|session\.cookie_secure|session\.cookie_samesite
session_set_cookie_params
header\s*\(\s*["']Set-Cookie:
```

## Examples

### HIGH — flag

```javascript
// Express — token không cờ
res.cookie("token", jwt);                    // thiếu httpOnly + secure + sameSite
// XSS bất kỳ → document.cookie lộ token
```

```javascript
// express-session — secure tắt
app.use(session({
  secret: process.env.S,
  cookie: { secure: false }                  // gửi qua HTTP; mặc định không httpOnly? (express-session có httpOnly mặc định, nhưng secure:false là vấn đề)
}));
```

```php
<?php
// PHP — session id không cờ
setcookie("sid", $sessionId);                // không httponly, không secure
```

```python
# Flask — login không rotate session (session fixation)
@app.post("/login")
def login():
    if check(user):
        session["uid"] = user.id             # tái dùng session id cũ trước login
```

### NOT critical — không flag (hoặc downgrade)

```javascript
// Đầy đủ cờ — SAFE
res.cookie("token", jwt, {
  httpOnly: true, secure: true, sameSite: "lax", maxAge: 3600_000
});
```

```python
# Django settings — SAFE
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
```

```php
<?php
setcookie("sid", $id, ["httponly" => true, "secure" => true, "samesite" => "Lax"]);
```

## Fix recommendation

1. **Mọi cookie auth/session**: `HttpOnly` + `Secure` + `SameSite=Lax` (hoặc `Strict` cho hành động nhạy cảm):
   ```javascript
   res.cookie("token", jwt, { httpOnly: true, secure: true, sameSite: "lax" });
   ```
2. **Framework config tập trung**:
   - Django: `SESSION_COOKIE_HTTPONLY/SECURE/SAMESITE`, `CSRF_COOKIE_SECURE`
   - Flask: `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_SAMESITE="Lax"`
   - PHP: `session.cookie_httponly=1`, `session.cookie_secure=1`, `session.cookie_samesite=Lax`
3. **Regenerate session id sau login** (chống fixation): Flask `session.regenerate`/đổi key, PHP `session_regenerate_id(true)`, Express `req.session.regenerate`.
4. **Đặt `maxAge`/expiry** + invalidate khi logout (server-side).
5. **`__Host-` prefix** cho cookie quan trọng để buộc Secure + path=/ + không domain.

## Cross-references

- Rule `03-xss`: thiếu HttpOnly biến mọi XSS thành chiếm phiên
- Rule `11-csrf`: thiếu SameSite làm CSRF dễ hơn
- Rule `12-broken-access-control`: session không invalidate/rotate = lỗ hổng quản lý phiên
- Rule `27-security-headers`: cùng nhóm "hardening cấu hình HTTP"
