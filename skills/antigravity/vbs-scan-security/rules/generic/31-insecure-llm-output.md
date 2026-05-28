---
id: INSECURE-LLM-OUTPUT
severity_max: CRITICAL
applies_to: all
---

# Insecure LLM Output Handling — OWASP LLM02

## Intent

Output của LLM được đưa thẳng vào **sink nguy hiểm** mà không kiểm tra. Vì output LLM có thể bị thao túng (qua prompt injection — rule `30`), phải coi nó là **L1 / untrusted**. Nếu app `eval()` code LLM, chạy SQL/shell LLM sinh, hoặc render HTML LLM trả về → attacker dùng prompt injection để đạt **RCE, SQLi, XSS** một cách gián tiếp.

Đây là sai lầm kinh điển của vibe code "AI agent": tin tưởng output mô hình như thể nó là code nội bộ.

## Khi nào CRITICAL

- Output LLM vào **`eval`/`exec`/`os.system`/`child_process`** (RCE) — kể cả "code interpreter" tự chế không sandbox
- Output LLM dựng câu **SQL** rồi execute (SQLi)
- Output LLM render bằng `dangerouslySetInnerHTML`/`v-html`/`innerHTML`/template (XSS)
- Output LLM thành **đường dẫn file/lệnh/redirect** không validate

## Khi nào HIGH (giảm cấp)

- Output vào sink ít nghiêm trọng (ghi log có cấu trúc, hiển thị text đã escape)
- Có sandbox/allowlist nhưng chưa chặt
- Code execution trong sandbox cô lập (gVisor/Firecracker/WASM) — vẫn cần review

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Grep** điểm nhận output LLM: biến gán từ `completion.choices[].message.content`, `response.text`, `.content[].text`, `message.content`
2. **Trace xuôi**: output đó đi đâu?
   - `eval`/`exec`/`Function`/`subprocess`/`child_process` → CRITICAL (RCE)
   - `db.query`/`execute` ghép chuỗi → CRITICAL (SQLi)
   - `dangerouslySetInnerHTML`/`v-html`/`innerHTML`/`render_template_string` → XSS/SSTI
   - `redirect`/`open(path)`/`requests.get(url)` → open-redirect/path-traversal/SSRF
3. **Verify**: có parse có cấu trúc (JSON schema), escape, parameterize, sandbox không?
4. Flag theo sink: eval/SQL/shell = CRITICAL; HTML render = HIGH→CRITICAL tùy ngữ cảnh

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

```
# Biến chứa output LLM (đặt tên theo dự án) rồi vào sink:
(eval|exec|Function|compile)\s*\(.*(completion|response|message|llm|ai_|gpt|answer)
(os\.system|subprocess|child_process|spawn|popen)\s*\(.*(response|content|output)
(execute|query|raw)\s*\(.*(response|content|llm|answer)
dangerouslySetInnerHTML|v-html|innerHTML\s*=.*(response|content|message)
render_template_string\s*\(.*(response|content|answer)
\.choices\[0\]\.message\.content|\.content\[0\]\.text|response\.text
```

## Examples

### CRITICAL — flag

```python
# "Code interpreter" tự chế — eval output LLM = RCE
code = client.chat.completions.create(...).choices[0].message.content
result = eval(code)                                   # output LLM bị injection → RCE
```

```python
# LLM sinh SQL rồi execute thẳng
sql = llm_generate_sql(user_question)                 # output untrusted
rows = db.execute(sql)                                # SQLi gián tiếp
```

```jsx
// Render markdown/HTML từ LLM không sanitize
const answer = await getLLMAnswer(q);
return <div dangerouslySetInnerHTML={{ __html: answer }} />;  // XSS qua injection
```

```javascript
// Output LLM thành lệnh shell
const cmd = await llm("convert this file: " + name);
exec(cmd);                                            // RCE
```

### NOT critical — không flag (hoặc downgrade)

```python
# Parse có cấu trúc + validate, KHÔNG eval
import json
data = json.loads(resp.choices[0].message.content)    # structured output
action = data["action"]
if action in ALLOWED_ACTIONS:                          # allowlist
    dispatch(action)
```

```jsx
// Render text thuần (React auto-escape) — SAFE
return <div>{answer}</div>;
// hoặc sanitize markdown: DOMPurify.sanitize(marked(answer))
```

```python
# Code execution trong sandbox cô lập + tài nguyên giới hạn
run_in_wasm_sandbox(code, timeout=2, no_network=True)
```

## Fix recommendation

1. **KHÔNG `eval`/`exec` output LLM.** Nếu cần "agent" hành động: dùng **function calling có schema + allowlist**, không sinh-rồi-chạy code tự do.
2. **SQL**: LLM chỉ chọn intent/param; câu query do code dựng với **parameterized** (rule `02`).
3. **HTML**: render text thuần (auto-escape) hoặc `DOMPurify` cho markdown; tránh `dangerouslySetInnerHTML`/`v-html` (rule `03`).
4. **Structured output**: ép JSON schema (response_format/tool schema), validate trước khi dùng.
5. **Sandbox** nếu bắt buộc chạy code: WASM/gVisor/Firecracker, không network, giới hạn CPU/RAM/timeout.
6. **Coi mọi output LLM là L1**: áp lại đúng rule của sink tương ứng (02/03/10/21/22/24).

## Cross-references

- Rule `30-prompt-injection`: nguồn gốc — injection vào tạo ra output độc
- Rule `21-command-injection` / `02-sql-injection` / `03-xss` / `22-ssti`: sink cụ thể mà output LLM rơi vào
- Rule `12-broken-access-control`: agent LLM hành động phải trong quyền của user
