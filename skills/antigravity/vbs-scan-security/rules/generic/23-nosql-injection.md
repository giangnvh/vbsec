---
id: NOSQL-INJECTION
severity_max: CRITICAL
applies_to: all
---

# NoSQL Injection

## Intent

Input từ user (L1) đưa thẳng vào query NoSQL (MongoDB, Mongoose, CouchDB...) mà không ép kiểu. Khác SQLi ở chỗ attacker không inject chuỗi — họ inject **kiểu dữ liệu / operator**. Với body JSON, `username[$ne]=` biến `req.body.username` từ string thành object `{"$ne": null}` → **bypass auth, dump data, DoS, hoặc RCE qua `$where`** (JavaScript chạy server-side).

Vibe code dính nặng vì AI hay viết `User.find(req.query)` / `db.users.find({user: req.body.user})` cho gọn, và Express `body-parser`/`qs` tự parse `a[$gt]=` thành nested object.

## Khi nào CRITICAL

- L1 (req.body/req.query) đưa nguyên vào filter MongoDB mà không `String()` ép kiểu: `find(req.query)`, `findOne({user: req.body.user, pass: req.body.pass})`
- Dùng `$where` với chuỗi ghép L1 (chạy JS server-side → RCE/DoS): `$where: "this.x == '" + input + "'"`
- `$regex`/`$function` (Mongo 4.4+) với input user → ReDoS hoặc code exec
- Endpoint login/auth dùng pattern này (bypass `{"$ne": null}` cho cả username/password)

## Khi nào HIGH (giảm cấp)

- Có schema validation (Mongoose strict, Joi/Zod) ép kiểu trước query
- Input chỉ dùng cho projection/sort an toàn, không phải filter quyền
- Endpoint admin-only có guard rõ ràng

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** sink: `.find(`, `.findOne(`, `.findOneAndUpdate(`, `.aggregate(`, `.deleteOne(`, `$where`, `$regex`, `$function`
2. **Read** handler: filter object lấy field từ đâu?
   - `{ user: req.body.user }` → nếu `req.body.user` là object (không ép `String`) → L1 inject operator
   - `find(req.query)` / `find(req.body)` → nguyên L1 thành filter → cực nguy
3. **Trace** kiểu: framework có auto-parse `a[$ne]` thành object không? (Express qs có) → attacker control TYPE
4. **Verify**: có `String(x)` / schema cast / `mongo-sanitize` không?
5. Flag CRITICAL khi L1 (chưa ép kiểu) → filter/`$where`

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Node.js / Mongoose
```
\.(find|findOne|findOneAndUpdate|updateOne|deleteOne|count)\s*\(\s*req\.(body|query|params)
\.(find|findOne)\s*\(\s*\{[^}]*req\.(body|query)
\$where\s*:
\$where\s*:\s*["'][^"']*["']\s*\+
\.\$where|new\s+Function
\$regex\s*:\s*req\.
```

### Python (pymongo / motor)
```
\.find\s*\(\s*request\.(json|args|form)
\.find_one\s*\(\s*\{[^}]*request\.
\$where
collection\.(find|find_one|delete_many)\s*\(\s*[a-z_]*request
```

### PHP (MongoDB driver)
```
->find\s*\(\s*\$_(GET|POST|REQUEST)
\$where
new\s+MongoDB\\.*\$_
```

## Examples

### CRITICAL — flag

```javascript
// Express + Mongoose — auth bypass qua operator injection
app.post("/login", async (req, res) => {
  const user = await User.findOne({
    username: req.body.username,    // L1 — chưa ép kiểu
    password: req.body.password     // L1
  });
  if (user) return res.json({ token: sign(user) });
});
// Exploit: {"username":{"$ne":null},"password":{"$ne":null}} → login thành admin đầu tiên
```

```javascript
// $where với JS injection — RCE/DoS
const q = req.query.q;                                  // L1
db.collection("users").find({ $where: `this.name == '${q}'` });
// Exploit: q = '; while(true){}  → DoS;  hoặc payload đọc data cross-record
```

```python
# pymongo — nguyên request.json thành filter
@app.post("/search")
def search():
    users = db.users.find(request.json)   # L1 nguyên khối
    return jsonify(list(users))
# Exploit: {"age": {"$gt": 0}} dump all; {"$where": "..."} chạy JS
```

### NOT critical — không flag (hoặc downgrade)

```javascript
// Ép kiểu String — operator injection bị chặn
const user = await User.findOne({
  username: String(req.body.username),
  password: String(req.body.password)
});
```

```javascript
// Schema validation (Zod) trước query — SAFE
const { username } = loginSchema.parse(req.body);   // ép string
await User.findOne({ username });
```

```python
# Ép kiểu rõ ràng + field whitelist — SAFE
uid = str(request.json.get("id", ""))
db.users.find_one({"_id": uid})
```

## Fix recommendation

1. **Luôn ép kiểu** input dùng trong filter:
   ```javascript
   User.findOne({ username: String(req.body.username) });
   ```
2. **Validate schema** trước query (Mongoose strict mode, Joi, Zod, Pydantic) — reject object khi mong đợi string.
3. **Cấm `$where` / `$function`** với input user. Nếu cần điều kiện phức tạp, dùng aggregation pipeline có kiểm soát.
4. **Sanitize** key bắt đầu bằng `$` / chứa `.`: dùng `express-mongo-sanitize`, `mongo-sanitize`.
5. **Auth**: so khớp password bằng hash compare riêng (`bcrypt.compare`), KHÔNG để password vào filter DB.

## Cross-references

- Rule `02-sql-injection`: cùng họ injection nhưng SQL inject chuỗi, NoSQL inject operator/type
- Rule `12-broken-access-control`: NoSQL auth-bypass `{"$ne":null}` = thủng access control
- Rule `08-insecure-deserialization`: `$where` JS = một dạng eval untrusted code
- Overlay `rules/languages/typescript/02-sql-injection.md`: chi tiết Mongoose `$where`/`$expr`
