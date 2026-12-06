#!/usr/bin/env bash
# 一键部署：体检 → 生成 .env → 构建 → 起服务 → 自检 → 跑靶场验证。
#
# 用法：bash scripts/install.sh
# 目标：在干净机器上一条命令跑到「能扫、能出报告」。
set -euo pipefail

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; BOLD=$'\033[1m'; NC=$'\033[0m'
say() { printf '\n%s%s%s\n' "$BOLD" "$1" "$NC"; }
ok()  { printf '%s  ✓ %s%s\n' "$GREEN" "$1" "$NC"; }
die() { printf '%s  ✗ %s%s\n' "$RED" "$1" "$NC"; exit 1; }

cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)

say "=== 0. 部署前体检 ==="
if ! bash scripts/preflight.sh; then
    die "体检未通过，先解决上面的阻断项再执行本脚本"
fi

say "=== 1. 生成配置 ==="
if [ -f .env ]; then
    ok ".env 已存在，沿用（如要重设请先删除）"
else
    [ -f .env.example ] || die "缺少 .env.example"
    cp .env.example .env
    # 生成随机密钥/口令，不留占位符
    rand() { openssl rand -hex "$1" 2>/dev/null || head -c "$1" /dev/urandom | xxd -p | head -c $(( $1 * 2 )); }
    python3 - <<'PYEOF'
import re, secrets, pathlib
p = pathlib.Path(".env")
t = p.read_text(encoding="utf-8")
repl = {
    "SECRET_KEY": secrets.token_hex(32),
    "POSTGRES_PASSWORD": secrets.token_urlsafe(24),
    "REDIS_PASSWORD": secrets.token_urlsafe(24),
    "ADMIN_INITIAL_PASSWORD": secrets.token_urlsafe(16),
}
for k, v in repl.items():
    if re.search(rf"^{k}=", t, re.M):
        t = re.sub(rf"^{k}=.*$", f"{k}={v}", t, flags=re.M)
    else:
        t += f"\n{k}={v}"
p.write_text(t, encoding="utf-8")
PYEOF
    ok "已生成 .env（随机密钥/口令）"
    chmod 600 .env
fi

say "=== 2. 构建镜像 ==="
# 两个硬要求，都是踩出来的：
# 1. DOCKER_BUILDKIT=0 —— buildkit 在部分环境静默失败，让人以为
#    "改了没生效"，实际是镜像根本没重建。
# 2. 每个服务用 docker build 单独构建，不用 compose build ——
#    `docker compose build --no-cache` 的 --no-cache 不会传给底层
#    docker build，会静默复用旧层，容器里跑的还是旧代码。
#    （验证方法：docker exec <容器> grep -c <新加的字符串> /app/...）
build_one() {
    local name="$1" dockerfile="$2"
    echo "  → $name"
    DOCKER_BUILDKIT=0 docker build --no-cache \
        -t "rs-${name}:latest" -f "$dockerfile" . || return 1
}
build_one backend docker/Dockerfile.backend || bad "backend 构建失败"
build_one celery_worker docker/Dockerfile.backend || bad "celery_worker 构建失败"
build_one scan-runner docker/Dockerfile.scanner || bad "scan-runner 构建失败"
build_one frontend docker/Dockerfile.frontend || bad "frontend 构建失败"
ok "镜像构建完成"

say "=== 3. 启动服务 ==="
docker compose up -d
ok "容器已启动"

say "=== 4. 等待就绪 ==="
for i in $(seq 1 60); do
    if curl -sf -m 3 http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
        ok "后端就绪（${i}0s 内）"
        break
    fi
    if [ "$i" -eq 60 ]; then
        docker compose logs --tail 30 backend
        die "后端 600s 内未就绪"
    fi
    sleep 10
done

say "=== 5. 管理员密码 ==="
if [ -f data/init-password ]; then
    ok "初始密码已写入 data/init-password"
    printf '    用户名 admin，密码见该文件（不要外传）\n'
else
    printf '%s  ! 未找到 data/init-password，检查 ADMIN_INITIAL_PASSWORD%s\n' "$YELLOW" "$NC"
fi

say "=== 6. 冒烟自检 ==="
if python3 scripts/e2e_smoke.py 2>&1 | tail -5; then
    ok "冒烟测试通过"
else
    printf '%s  ! 冒烟测试有失败项，服务可用性存疑，请查看上方面输出%s\n' "$YELLOW" "$NC"
fi

say ""
say "════════════════════════════════════════"
printf '%s部署完成%s\n\n' "$GREEN" "$NC"
printf '  前端  http://127.0.0.1:3000\n'
printf '  后端  http://127.0.0.1:8000/api/health\n'
printf '  管理  admin（密码见 data/init-password）\n\n'
printf '  下一步：登录后到「靶场自检」点一次自检，确认扫描链路能打出洞\n'
