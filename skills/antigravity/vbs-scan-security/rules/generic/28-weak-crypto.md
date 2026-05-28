---
id: WEAK-CRYPTO
severity_max: HIGH
applies_to: all
---

# Weak Cryptography & Insecure Randomness

## Intent

Dùng nguyên thủy mật mã yếu hoặc nguồn ngẫu nhiên **không an toàn về mật mã** cho mục đích bảo mật:
- **`Math.random()` / `random` / `rand()` / `mt_rand()`** sinh token, session id, OTP, password reset, API key → **đoán được** (PRNG không crypto-secure).
- **Cipher yếu**: DES, 3DES, RC4, AES-**ECB** (lộ pattern plaintext), hardcoded/static **IV**, tái dùng key/nonce.
- **Hash yếu cho chữ ký/integrity**: MD5, SHA1.
- **So sánh secret không constant-time**: `==`/`===` trên token/HMAC → **timing attack** rò rỉ từng byte.

> Khác rule `13-weak-password-hashing` (chuyên về lưu password). Rule này về **token generation + cipher + so sánh secret**.

## Khi nào HIGH

- `Math.random()`/`random.random()`/`rand()` dùng cho token bảo mật (reset password, session, OTP, CSRF token, API key)
- ECB mode, static IV/nonce, key reuse trong mã hóa dữ liệu nhạy cảm
- So sánh token/HMAC/signature bằng `==` (timing attack) ở endpoint auth/webhook
- DES/RC4/MD5/SHA1 dùng cho chữ ký hoặc bảo vệ integrity

## Khi nào MEDIUM/LOW (giảm cấp)

- `Math.random()` dùng cho thứ không bảo mật (màu sắc, jitter, id tạm hiển thị)
- MD5/SHA1 dùng làm checksum **không** liên quan bảo mật (cache key, dedup file)
- Cipher yếu nhưng dữ liệu không nhạy cảm

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** PRNG + cipher + compare: `Math.random`, `random.random`, `mt_rand`, `rand(`, `math/rand`, `DES`, `RC4`, `ECB`, `createCipher\(`, `==`/`===` gần `token`/`hmac`/`signature`
2. **Read**: kết quả random/cipher dùng vào việc gì? **Bảo mật** (token/secret) hay **trang trí**?
3. **Phân loại mục đích** — đây là điểm quyết định severity:
   - Token/secret/OTP/key → HIGH
   - Hiển thị/non-security → MEDIUM/không flag
4. **So sánh secret**: có dùng `crypto.timingSafeEqual`/`hmac.compare_digest`/`hash_equals` không?
5. **IV/nonce**: hardcoded hay random mỗi lần? Mode có phải GCM/CTR/CBC (không ECB)?

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### JavaScript / Node
```
Math\.random\s*\(\s*\)                        # trace: token? otp? id?
crypto\.createCipher\s*\(                      # deprecated, dùng IV ẩn — dùng createCipheriv
(===|==)\s*.*(token|secret|signature|hmac|hash)
\b(aes-\d+-ecb|des|rc4)\b
```

### Python
```
\brandom\.(random|randint|choice|getrandbits)\b   # vs secrets module
hashlib\.(md5|sha1)\s*\(                            # nếu dùng cho chữ ký
Crypto\.Cipher.*MODE_ECB
==\s*.*(token|signature|mac)                        # vs hmac.compare_digest
```

### PHP / Go / Java
```
\b(mt_rand|rand|uniqid)\s*\(                        # vs random_bytes
md5\s*\(|sha1\s*\(
math/rand                                           # Go: vs crypto/rand
DES|RC4|ECB|Cipher\.getInstance\(\s*"AES"\s*\)      # "AES" mặc định = ECB ở Java!
```

## Examples

### HIGH — flag

```javascript
// Token reset password đoán được
const token = Math.random().toString(36).slice(2);    // PRNG không crypto
await db.saveResetToken(user.id, token);
// Attacker brute-force/đoán được token → chiếm tài khoản
```

```python
# OTP từ random thường
import random
otp = str(random.randint(100000, 999999))             # đoán được khi biết seed/thời điểm
```

```javascript
// So sánh chữ ký webhook không constant-time → timing attack
if (req.headers["x-signature"] === computeHmac(body)) { ... }
```

```java
// Java: "AES" mặc định = ECB mode
Cipher c = Cipher.getInstance("AES");                 // ECB! lộ pattern
```

### NOT critical — không flag (hoặc downgrade)

```javascript
// Token bằng CSPRNG — SAFE
const token = require("crypto").randomBytes(32).toString("hex");
// So sánh constant-time
crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
```

```python
# secrets module — SAFE
import secrets
token = secrets.token_urlsafe(32)
import hmac
hmac.compare_digest(sig_a, sig_b)
```

```javascript
// Math.random cho hiển thị, không bảo mật — không flag
const placeholderColor = `hsl(${Math.random()*360}, 50%, 50%)`;
```

## Fix recommendation

1. **Token/secret luôn dùng CSPRNG**:
   - Node: `crypto.randomBytes(32)` / `crypto.randomUUID()`
   - Python: `secrets.token_urlsafe()` / `secrets.token_bytes()`
   - PHP: `random_bytes()` / `bin2hex(random_bytes(16))`
   - Go: `crypto/rand` (KHÔNG `math/rand`)
2. **So sánh secret constant-time**: `crypto.timingSafeEqual` (Node), `hmac.compare_digest` (Python), `hash_equals` (PHP), `subtle.ConstantTimeCompare` (Go).
3. **Cipher**: AES-**GCM** (authenticated) hoặc AES-CBC + HMAC; IV/nonce **random mỗi lần**, không tái dùng. Tránh ECB/DES/RC4.
4. **Integrity/chữ ký**: SHA-256+ với HMAC; bỏ MD5/SHA1.
5. **Đừng tự cuộn crypto** — dùng libsodium / `cryptography` / Web Crypto.

## Cross-references

- Rule `13-weak-password-hashing`: cùng họ crypto nhưng chuyên lưu password (bcrypt/argon2)
- Rule `14-jwt-none-algorithm`: JWT secret yếu / so sánh chữ ký = cùng nhóm
- Rule `01-hardcoded-secret`: IV/key hardcoded vừa là weak-crypto vừa là secret lộ
