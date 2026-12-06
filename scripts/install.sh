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
    local extra=""
    # build 阶段不继承 docker daemon 的代理（那只对 pull 生效），
    # 在有代理的机器上 pip/npm 会卡在证书校验。
    if [ -n "${HTTP_PROXY:-}" ] || [ -n "${http_proxy:-}" ]; then
        local p="${HTTP_PROXY:-$http_proxy}"
        extra="--build-arg HTTP_PROXY=$p --build-arg HTTPS_PROXY=$p"
    fi
    DOCKER_BUILDKIT=0 docker build --no-cache $extra \
        -t "rs-${name}:latest" -f "$dockerfile" . || die "$name 构建失败"
}
build_one backend docker/Dockerfile.backend
build_one celery_worker docker/Dockerfile.backend
build_one scan-runner docker/Dockerfile.scanner
build_one frontend docker/Dockerfile.frontend
ok "镜像构建完成"

say "=== 3. 启动服务 ==="
# docker.sock 的 GID 因发行版而异（Ubuntu 系 1001、Debian 系 999、CentOS 系 998）。
# compose 里写死一个值，换台机器 scan-runner 就连不上 daemon ——
# 但 /health 依然返回 200，扫描时却全挂，极难排查。
DOCKER_GID=$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || echo "")
if [ -n "$DOCKER_GID" ]; then
    if grep -q "DOCKER_GID" .env 2>/dev/null; then
        sed -i.bak "s/^DOCKER_GID=.*/DOCKER_GID=$DOCKER_GID/" .env && rm -f .env.bak
    else
        echo "DOCKER_GID=$DOCKER_GID" >> .env
    fi
    # compose 里 group_add 读这个变量
    python3 - "$DOCKER_GID" <<'PYEOF'
import re, sys, pathlib
gid = sys.argv[1]
p = pathlib.Path("docker-compose.yml")
t = p.read_text(encoding="utf-8")
if 'group_add' in t and 'DOCKER_GID' not in t:
    t = re.sub(r'group_add:\s*\n\s*- "[^"]*"', 'group_add:\n      - "${DOCKER_GID:-0}"', t)
    t = re.sub(r'group_add:\s*\n\s*- \S+', 'group_add:\n      - "${DOCKER_GID:-0}"', t)
    p.write_text(t, encoding="utf-8")
PYEOF
    ok "docker.sock GID = $DOCKER_GID 已写入 .env"
fi

docker compose up -d
ok "容器已启动"

say "=== 3.5 准备 nuclei 模板 ==="
# 模板是扫描能力的根。空模板 = 每次都扫出 0 漏洞，而且不报错。
# 这里做三件事：确认卷存在、检查里面有没有模板、空了就从镜像里导一份。
# 卷名前缀必须和 compose 实际用的一致。不能靠 basename 猜 ——
# 目录名是 RedScope（大写），compose 项目名是小写 redscope，
# 猜错就会新建一个空卷，然后「导入成功」到错误的卷里，
# 真正在用的那个还是空的 → 扫描永远 0 漏洞。
PROJECT=$(docker compose config --format json 2>/dev/null \
    | python3 -c "import sys,json;print(json.load(sys.stdin).get('name',''))" 2>/dev/null \
    || echo "")
[ -z "$PROJECT" ] && PROJECT=$(basename "$ROOT" | tr '[:upper:]' '[:lower:]')
TPL_VOL="${PROJECT}_nuclei_templates"
if ! docker volume inspect "$TPL_VOL" >/dev/null 2>&1; then
    docker volume create "$TPL_VOL" >/dev/null
fi
TPL_COUNT=$(docker run --rm -v "$TPL_VOL":/t alpine sh -c "find /t -name '*.yaml' 2>/dev/null | wc -l" 2>/dev/null || echo 0)
if [ "${TPL_COUNT:-0}" -lt 100 ]; then
    printf '%s  ! 模板卷里只有 %s 个模板，尝试从 nuclei 镜像导入...%s\n' "$YELLOW" "${TPL_COUNT:-0}" "$NC"
    docker run --rm -v "$TPL_VOL":/t projectdiscovery/nuclei:v3.3.8 \
        sh -c "cp -r /root/nuclei-templates/. /t/ 2>/dev/null || true" >/dev/null 2>&1 || true
    TPL_COUNT=$(docker run --rm -v "$TPL_VOL":/t alpine sh -c "find /t -name '*.yaml' 2>/dev/null | wc -l" 2>/dev/null || echo 0)
    if [ "${TPL_COUNT:-0}" -lt 100 ]; then
        printf '%s  ! 导入后仍只有 %s 个模板，nuclei 将无法检出漏洞。请手动导入。%s\n' "$RED" "${TPL_COUNT:-0}" "$NC"
    else
        ok "已导入 $TPL_COUNT 个模板"
    fi
else
    ok "模板卷已有 $TPL_COUNT 个模板"
fi

# 把卷名写进 .env：scan-runner 自己没挂模板目录，探测不到真实卷名，
# 只能靠这个变量。不写的话它会 fallback 到硬编码的 redscope_nuclei_templates，
# 项目名一旦不同（客户自定义目录名）就会挂空卷 → 扫描永远 0 漏洞。
if grep -q "^NUCLEI_TEMPLATES_VOL=" .env 2>/dev/null; then
    sed -i.bak "s|^NUCLEI_TEMPLATES_VOL=.*|NUCLEI_TEMPLATES_VOL=$TPL_VOL|" .env && rm -f .env.bak
else
    echo "NUCLEI_TEMPLATES_VOL=$TPL_VOL" >> .env
fi
ok "模板卷名已写入 .env: $TPL_VOL"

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
