---
id: PROTOTYPE-POLLUTION
severity_max: HIGH
applies_to: all
---

# Prototype Pollution (JavaScript/TypeScript)

## Intent

Đặc trưng JS/TS: attacker gửi key `__proto__`, `constructor.prototype`, hoặc `prototype` trong JSON/query, code merge/clone/set-path **đệ quy** mà không lọc → ghi đè thuộc tính lên **`Object.prototype`** → ảnh hưởng MỌI object trong app. Hậu quả: **DoS, bypass logic (vd `isAdmin` mặc định true), thậm chí RCE** khi gadget chain gặp `child_process`/template/`eval`.

Vibe code dính vì AI hay viết hàm deep-merge tự chế hoặc dùng `_.merge`/`_.set` bản cũ với `req.body`/query nguyên khối.

## Khi nào HIGH

- Deep-merge/clone/set-by-path đệ quy nhận L1 (`req.body`, `req.query` đã parse nested) mà không chặn `__proto__`/`constructor`/`prototype`
- Dùng lib có CVE prototype pollution (lodash `<4.17.21` `merge/set/setWith`, `set-value`, `dot-prop` cũ, `minimist` cũ)
- Gán theo path động: `obj[a][b] = val` với `a`/`b` từ L1

## Khi nào MEDIUM (giảm cấp)

- Merge nông (1 cấp, `Object.assign` không đệ quy) — không pollute prototype
- Có freeze prototype hoặc dùng `Map`/`Object.create(null)`
- Input không reach gadget nguy hiểm (chỉ DoS nhẹ)

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** merge/clone/set: `merge(`, `extend(`, `defaultsDeep`, `_.set`, `setWith`, `Object.assign` (deep custom), `JSON.parse` + merge, `for (key in src)` recursive
2. **Read** hàm merge: có **đệ quy** không? Có check `key === "__proto__"`/`"constructor"`/`"prototype"` và skip không?
3. **Trace** nguồn object merge vào: từ `req.body`/`req.query` (Express qs parse `a[__proto__][x]=1` thành nested) → L1
4. **Verify**: target có dùng `Object.create(null)` / `Map` / `hasOwnProperty` guard không?
5. Flag HIGH khi L1 nested → recursive merge/set không lọc proto key

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

```
\b(merge|deepMerge|deepAssign|extend|defaultsDeep|mergeWith)\s*\(
_\.(merge|set|setWith|defaultsDeep)\s*\(
for\s*\(\s*(const|let|var)?\s*\w+\s+in\s+         # for..in recursive copy
\[\s*[a-zA-Z_]+\s*\]\s*\[\s*[a-zA-Z_]+\s*\]\s*=    # obj[a][b] = (set by path)
JSON\.parse\s*\(.*req\.(body|query)
__proto__|constructor\s*\.\s*prototype
```

## Examples

### HIGH — flag

```javascript
// Deep-merge tự chế nhận req.body
function merge(target, src) {
  for (const k in src) {
    if (typeof src[k] === "object") merge(target[k] ??= {}, src[k]);  // không lọc __proto__
    else target[k] = src[k];
  }
}
app.post("/settings", (req, res) => merge(config, req.body));   // L1
// Exploit: {"__proto__":{"isAdmin":true}} → mọi object có isAdmin=true
```

```javascript
// lodash cũ
const _ = require("lodash");           // <4.17.21
_.merge({}, req.body);                  // CVE-2019-10744 / CVE-2020-8203
```

```javascript
// set theo path từ user
function setPath(obj, path, val) {
  const keys = path.split(".");
  let cur = obj;
  for (let i = 0; i < keys.length - 1; i++) cur = cur[keys[i]] ??= {};  // path từ L1
  cur[keys.at(-1)] = val;
}
setPath(data, req.query.path, req.query.value);   // path="__proto__.polluted"
```

### NOT critical — không flag (hoặc downgrade)

```javascript
// Lọc proto key — SAFE
function safeMerge(target, src) {
  for (const k of Object.keys(src)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    ...
  }
}
```

```javascript
// Dùng Map / Object.create(null) — không có prototype để pollute
const store = new Map();
const data = Object.create(null);
```

```javascript
// Shallow assign 1 cấp — không pollute prototype
const next = { ...defaults, ...req.body };   // (vẫn nên whitelist field cho mass-assignment)
```

## Fix recommendation

1. **Chặn key độc** trong mọi merge/set đệ quy: bỏ `__proto__`, `constructor`, `prototype`.
2. **Dùng `Map`** cho dict động, hoặc `Object.create(null)` (object không prototype).
3. **Cập nhật lib**: lodash `>=4.17.21`; tránh `set-value`/`dot-prop` cũ.
4. **`Object.freeze(Object.prototype)`** ở bootstrap (chặn ghi đè toàn cục).
5. **Validate bằng schema** (Zod/Joi/Ajv với `additionalProperties:false`) — chỉ nhận field khai báo.
6. `JSON.parse` reviver loại `__proto__`.

## Cross-references

- Rule `07-mass-assignment`: cùng họ "nhận nguyên object từ user" — pollution là biến thể nhắm prototype
- Rule `21-command-injection` / `31-insecure-llm-output`: gadget chain pollution có thể leo thang RCE
- Rule `20-outdated-dependency`: lib cũ là nguồn CVE prototype pollution
