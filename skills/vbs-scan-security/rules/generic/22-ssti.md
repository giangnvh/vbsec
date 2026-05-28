---
id: SSTI
severity_max: CRITICAL
applies_to: all
---

# Server-Side Template Injection (SSTI)

## Intent

Input từ user (L1) được ghép thẳng vào **chuỗi template** (template source), KHÔNG phải truyền vào như data của context. Template engine sẽ **eval** biểu thức trong `{{...}}` / `${...}` / `<%= %>` → attacker chạy code tùy ý trên server.

Phân biệt sống còn:
- `render_template("page.html", name=user)` → **SAFE** (user là data, engine auto-escape HTML).
- `render_template_string("Hello " + user)` → **CRITICAL** (user trở thành một phần của template source, bị eval).

Vibe code dính rất nặng: AI hay sinh `render_template_string(f"...{x}")`, `_.template(userInput)`, `new Function(...)`, hoặc nhét biến vào email/PDF template để "cho nhanh". Từ `{{7*7}}` → `49` (xác nhận SSTI) tới RCE chỉ vài bước.

## Khi nào CRITICAL

- L1 input ghép vào template source rồi đưa vào engine eval: Jinja2 `render_template_string`/`Template(...).render`, Twig `createTemplate`, Handlebars/EJS/Pug compile từ chuỗi user, Velocity/Freemarker/Thymeleaf inline, Go `text/template`+`Parse(userStr)`, ERB `ERB.new(userStr)`
- Engine cho RCE trực tiếp (Jinja2, Twig, Freemarker, Velocity, ERB) — payload truy cập class/runtime
- Endpoint public hoặc reachable từ untrusted input

## Khi nào HIGH (giảm cấp)

- Engine sandbox tốt hoặc chỉ eval logic-less (Mustache, Go `html/template` dùng đúng) — vẫn rò rỉ data nhưng khó RCE
- Input là L3/L4 (admin config template đã trust) — vẫn rủi ro insider
- Template chỉ render ra string nội bộ, không reach sink nguy hiểm

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** các sink compile-from-string: `render_template_string`, `Template(`, `from_string`, `\.compile(`, `_.template(`, `new Function(`, `ERB.new`, `createTemplate`, `text/template`+`Parse`
2. **Read** đầy đủ: chuỗi đưa vào engine là **hằng số/file** hay có **ghép L1**?
   - Nếu template source là file tĩnh + user chỉ là context var → SAFE
   - Nếu user nằm trong chính chuỗi template → nghi vấn cao
3. **Trace** biến ghép vào: từ `request.*` / `$_GET` / `req.body` → L1
4. **Verify**: có sandbox engine không? Có escape trước khi ghép không (vẫn không cứu được vì là code injection, không phải HTML injection)?
5. Chỉ flag CRITICAL khi L1 → template-source sink, engine có khả năng eval

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Python (Jinja2 / Flask / Django)
```
render_template_string\s*\(
Template\s*\(\s*f["']
Template\s*\(\s*["'][^"']*["']\s*[%+]
jinja2\.(Template|Environment)
\.from_string\s*\(
```

### Node.js (EJS / Handlebars / Pug / lodash / vm)
```
_\.template\s*\(
new\s+Function\s*\(
handlebars\.compile\s*\(\s*[^"'`]            # compile từ biến, không phải literal
ejs\.render\s*\(\s*[a-zA-Z_]                  # render chuỗi biến, không phải file
pug\.compile\s*\(\s*[a-zA-Z_]
vm\.runInNewContext|vm\.runInThisContext
```

### PHP (Twig / Smarty / Blade)
```
->createTemplate\s*\(
Twig.*loadTemplate.*\$
new\s+Smarty|->display\s*\(\s*"string:
Blade::render\s*\(\s*\$
```

### Java / Go / Ruby
```
freemarker|velocity|Thymeleaf.*expression
text/template.*\.Parse\s*\(\s*[a-zA-Z_]       # Go: parse từ biến
ERB\.new\s*\(
```

## Examples

### CRITICAL — flag

```python
# Flask — Jinja2 SSTI điển hình
@app.route("/hello")
def hello():
    name = request.args.get("name")             # L1
    return render_template_string("Hello " + name)  # name vào template source
# Exploit: ?name={{config.__class__.__init__.__globals__['os'].popen('id').read()}}
```

```javascript
// Node — lodash template từ user input
app.post("/render", (req, res) => {
  const tpl = _.template(req.body.template);     // L1 thành template source
  res.send(tpl({ user: req.user }));
});
// Exploit: template = "<%= global.process.mainModule.require('child_process').execSync('id') %>"
```

```php
<?php
// Twig — createTemplate với input
$template = $twig->createTemplate("Hi " . $_GET['name']);  // L1
echo $template->render();
// Exploit: name={{['id']|filter('system')}}
```

### NOT critical — không flag (hoặc downgrade)

```python
# Template là FILE tĩnh, user chỉ là context var — SAFE
@app.route("/hello")
def hello():
    name = request.args.get("name")
    return render_template("hello.html", name=name)   # name là data, auto-escape
```

```javascript
// EJS render từ file cố định, user là data — SAFE
res.render("profile", { name: req.query.name });
```

```python
# Template source là hằng số, user chỉ là biến render — SAFE
tpl = Template("Hello {{ name }}")    # source cố định
tpl.render(name=request.args.get("name"))
```

## Fix recommendation

1. **KHÔNG ghép user input vào template source.** Truyền user như **context variable**:
   ```python
   # BAD
   render_template_string(f"Hello {name}")
   # GOOD
   render_template("hello.html", name=name)   # hoặc Template("Hello {{name}}").render(name=name)
   ```
2. **Dùng engine logic-less** khi chỉ cần substitute đơn giản: Mustache thay Jinja2/Twig.
3. **Sandbox** nếu bắt buộc cho user sửa template: Jinja2 `SandboxedEnvironment`, Twig `SecurityPolicy` — nhưng coi đây là last resort, sandbox vẫn từng bị bypass.
4. **Tách data khỏi code**: dữ liệu động luôn đi qua context binding, không qua string concat.
5. **Defense in depth**: chạy app với least privilege, không cho process spawn shell.

## Cross-references

- Rule `21-command-injection`: SSTI thường leo thang thành RCE qua os/runtime trong template
- Rule `03-xss`: nhầm lẫn phổ biến — XSS là client-side, SSTI là server-side eval (nguy hơn nhiều)
- Rule `31-insecure-llm-output`: output LLM nhét vào template engine = SSTI qua AI
