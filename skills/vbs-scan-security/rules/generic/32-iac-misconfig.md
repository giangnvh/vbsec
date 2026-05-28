---
id: IAC-MISCONFIG
severity_max: CRITICAL
applies_to: all
---

# Infrastructure-as-Code Misconfiguration

## Intent

Vibe coder deploy bằng Dockerfile, docker-compose, Kubernetes, Terraform, GitHub Actions — và AI sinh config "chạy được" nhưng hổng bảo mật: container chạy **root**, port DB phơi ra `0.0.0.0`, security group `0.0.0.0/0`, S3 public, mount `docker.sock`, hoặc CI `pull_request_target` chạy code untrusted (**RCE pipeline → đánh cắp secret repo**).

Đây là lớp lỗ hổng nằm ngoài code ứng dụng nhưng thường là đường vào dễ nhất.

## Khi nào CRITICAL

- **CI/CD RCE**: GitHub Actions `pull_request_target` + checkout PR head + chạy script/build của PR (attacker PR → chạy code có quyền secret repo)
- Mount **`/var/run/docker.sock`** vào container (= root host)
- Terraform: SSH/DB port mở `0.0.0.0/0` **cộng** dịch vụ nhạy cảm; S3 bucket public-read/write chứa dữ liệu
- Secret hardcode trong Dockerfile `ENV`/`ARG`, compose `environment`, hoặc echo ra log CI

## Khi nào HIGH / MEDIUM (giảm cấp)

- Container chạy root (không `USER`), `privileged: true`, `hostNetwork`, thiếu resource limit → HIGH
- `FROM image:latest` (không pin), `ADD http://...`, `curl | sh` không checksum → HIGH (supply chain)
- Action ghim theo tag di động (`@v4`) thay vì SHA → MEDIUM (supply chain)
- Thiếu read-only FS / drop capabilities → MEDIUM

## Cách reasoning (KHÔNG pattern-match thuần)

1. **Nhận diện file IaC**: `Dockerfile*`, `docker-compose*.yml`, `*.tf`, `k8s`/`*.yaml` có `kind:`, `.github/workflows/*.yml`
2. **Đọc theo từng nền tảng** (xem patterns) — đừng chỉ grep, hiểu ngữ cảnh:
   - Dockerfile: có `USER` non-root cuối file? secret trong ENV/ARG? base image pin?
   - compose: port bind ra ngoài? `privileged`? mount socket? secret env?
   - Actions: trigger `pull_request_target`/`workflow_run` có checkout + run code PR? `${{ github.event.* }}` nhúng vào `run:` (script injection)?
   - Terraform: `cidr_blocks=["0.0.0.0/0"]`? `acl="public-read"`? `*_encrypted=false`? `publicly_accessible=true`?
3. **Đánh giá tác động + reachability**: production hay local-dev? exposed internet?
4. Flag severity theo mức tác động ở trên

## Search patterns (gợi ý — KHÔNG chạy literal, dùng Grep tool)

### Dockerfile
```
^FROM\s+\S+:latest|^FROM\s+\S+$               # không pin tag/digest
^ENV\s+.*(SECRET|PASSWORD|TOKEN|KEY)=         # secret trong layer
^ARG\s+.*(SECRET|PASSWORD|TOKEN|KEY)
^ADD\s+https?://                              # ADD remote URL
curl\s+.*\|\s*(sh|bash)                        # pipe-to-shell
# Cờ ĐỎ: KHÔNG có dòng `USER ` non-root nào
```

### docker-compose / Kubernetes
```
privileged:\s*true
/var/run/docker\.sock
network_mode:\s*["']?host|hostNetwork:\s*true
ports:\s*\n\s*-\s*["']?\d+:\d+                 # bind ra host (vs 127.0.0.1:)
environment:\s*[\s\S]*?(PASSWORD|SECRET|TOKEN|KEY)
hostPath:|runAsNonRoot:\s*false|allowPrivilegeEscalation:\s*true
```

### Terraform
```
cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"
acl\s*=\s*"public-read|public-read-write"
(storage_encrypted|encrypted)\s*=\s*false
publicly_accessible\s*=\s*true
```

### GitHub Actions
```
on:\s*[\s\S]*pull_request_target
actions/checkout.*ref:\s*\$\{\{\s*github\.event\.pull_request
run:\s*[\s\S]*\$\{\{\s*github\.event\.(issue|pull_request|comment)   # script injection
uses:\s*\S+@(main|master|v\d+)\s*$           # không pin SHA
```

## Examples

### CRITICAL — flag

```yaml
# GitHub Actions — pull_request_target chạy code PR untrusted
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with: { ref: ${{ github.event.pull_request.head.sha }} }   # code attacker
      - run: npm install && npm run build      # chạy script PR với SECRET repo
```

```yaml
# docker-compose — mount docker.sock = root host
services:
  app:
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock   # thoát container → host
```

```hcl
# Terraform — DB mở toàn internet
resource "aws_security_group_rule" "db" {
  from_port   = 5432
  cidr_blocks = ["0.0.0.0/0"]                  # Postgres phơi ra internet
}
```

### NOT critical — không flag (hoặc downgrade)

```dockerfile
# Pin digest + chạy non-root — SAFE
FROM node:20.11.1-alpine@sha256:abc...
RUN addgroup -S app && adduser -S app -G app
USER app
```

```yaml
# compose — bind localhost, secret qua secrets, không privileged
services:
  db:
    ports: ["127.0.0.1:5432:5432"]
    secrets: [db_password]
```

```yaml
# Actions — dùng pull_request (không target), action pin SHA
on: pull_request
- uses: actions/checkout@8f4b7f8...           # SHA pinned
```

## Fix recommendation

1. **Container non-root**: thêm `USER` non-root; `runAsNonRoot: true`, drop capabilities, read-only rootfs; KHÔNG `privileged`, KHÔNG mount `docker.sock`.
2. **Pin base image** theo digest (`@sha256:...`); tránh `:latest`, `ADD` remote, `curl | sh` (verify checksum).
3. **Secret**: dùng Docker/K8s secrets, BuildKit `--secret`, cloud secrets manager — KHÔNG `ENV`/`ARG`/`environment`.
4. **Network**: bind DB/admin port vào `127.0.0.1`; security group/CIDR theo least-privilege (không `0.0.0.0/0` cho SSH/DB).
5. **Terraform**: bật mã hóa storage/RDS, chặn public ACL (S3 Block Public Access), `publicly_accessible=false`.
6. **GitHub Actions**: tránh `pull_request_target` chạy code PR; pin action theo **SHA**; không nhúng `${{ github.event.* }}` vào `run:` (dùng env trung gian); `permissions:` tối thiểu.
7. Chạy scanner IaC: `trivy config`, `checkov`, `tfsec`, `kube-score`.

## Cross-references

- Rule `01-hardcoded-secret`: secret trong Dockerfile/compose/CI là giao điểm hai rule
- Rule `20-outdated-dependency`: base image/action cũ = supply chain (cùng họ)
- Rule `17-verbose-error-debug-mode`: debug/expose service trong config production
