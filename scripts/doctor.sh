#!/usr/bin/env bash
# RedScope 部署体检
#
# 为什么需要：这套系统有 7 个容器 + docker.sock 权限 + 外部镜像 + 模板卷，
# 任何一环没通，表现都是「能打开页面但扫描不出结果」——
# 客户会以为是工具不行，实际是环境没配好。
#
# 用法：./scripts/doctor.sh
# 退出码 0 = 全部通过，1 = 有严重问题
set -uo pipefail

cd "$(dirname "$0")/.."

RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'; NC='\033[0m'
FAIL=0
WARN=0

ok()   { echo -e "  ${GRN}✓${NC} $1"; }
warn() { echo -e "  ${YEL}!${NC} $1"; WARN=$((WARN+1)); }
bad()  { echo -e "  ${RED}✗${NC} $1"; FAIL=$((FAIL+1)); }

echo "=== 1. 容器 ==="
for c in db redis backend celery_worker celery_beat scan-runner frontend; do
    name="redscope-${c}-1"
    if docker ps --format '{{.Names}}' | grep -q "^${name}$"; then
        status=$(docker ps --filter "name=^${name}$" --format '{{.Status}}')
        if echo "$status" | grep -q "unhealthy"; then
            bad "$c 运行但不健康（${status}）"
        else
            ok "$c"
        fi
    else
        bad "$c 未运行"
    fi
done

echo ""
echo "=== 2. 后端 API ==="
health=$(curl -s -m 5 http://127.0.0.1:8000/api/health 2>/dev/null)
if echo "$health" | grep -q '"status":"ok"'; then
    ok "API 健康检查通过"
else
    bad "API 无响应或状态异常: ${health:0:80}"
fi

echo ""
echo "=== 3. scan-runner 与 docker 连接 ==="
# 这一项最容易出问题：GID 不对时 /health 返回 503，
# 表现为「扫描任务提交成功但 0 条结果」。
sr=$(curl -s -m 5 http://127.0.0.1:9090/health 2>/dev/null)
if echo "$sr" | grep -q '"docker":"connected"'; then
    ok "scan-runner 已连接 docker"
else
    bad "scan-runner 连不上 docker —— 检查 DOCKER_GID（${sr}）"
fi

echo ""
echo "=== 4. 数据库 ==="
cnt=$(docker exec redscope-db-1 psql -U redscope -d redscope -t -A -c \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';" 2>/dev/null)
if [ -n "$cnt" ] && [ "$cnt" -gt 20 ]; then
    ok "表结构已初始化（$cnt 张表）"
else
    bad "数据库表不完整（${cnt:-无法连接}）"
fi

idx=$(docker exec redscope-db-1 psql -U redscope -d redscope -t -A -c \
    "SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname LIKE 'ix_%';" 2>/dev/null)
if [ -n "$idx" ] && [ "$idx" -ge 10 ]; then
    ok "业务索引已创建（$idx 个）"
else
    warn "业务索引偏少（${idx:-0} 个），大项目查询会慢"
fi

echo ""
echo "=== 5. 插件 ==="
plugins=$(curl -s -m 5 http://127.0.0.1:8000/api/v1/plugins -H "Authorization: Bearer x" 2>/dev/null)
pcount=$(docker exec redscope-db-1 psql -U redscope -d redscope -t -A -c "SELECT count(*) FROM plugins;" 2>/dev/null || echo 0)
if [ "${pcount:-0}" -ge 15 ]; then
    ok "插件已入库（$pcount 个）"
else
    warn "插件数偏少（${pcount:-0}），检查 plugins/builtin/*.yaml"
fi

echo ""
echo "=== 6. 扫描引擎镜像 ==="
missing=0
for img in instrumentisto/nmap:7.95 projectdiscovery/nuclei:v3.3.8 \
           projectdiscovery/httpx:v1.6.9 sec32/dirsearch:latest \
           parrotsec/sqlmap:latest parrotsec/ffuf:latest; do
    if docker image inspect "$img" >/dev/null 2>&1; then
        ok "$img"
    else
        warn "$img 未拉取（执行 docker pull ${img}）"
        missing=$((missing+1))
    fi
done

echo ""
echo "=== 7. 字典 ==="
if [ -f data/wordlists/common.txt ]; then
    lines=$(wc -l < data/wordlists/common.txt | tr -d ' ')
    ok "字典存在（$lines 条）"
else
    bad "字典缺失：data/wordlists/common.txt（ffuf 会扫不出结果）"
fi

echo ""
echo "=== 8. 磁盘 ==="
avail=$(df -h . | tail -1 | awk '{print $4}')
used_pct=$(df . | tail -1 | awk '{print $5}' | tr -d '%')
if [ "${used_pct:-0}" -ge 90 ]; then
    bad "磁盘使用率 ${used_pct}%（可用 ${avail}），扫描结果会写满"
else
    ok "磁盘可用 ${avail}（已用 ${used_pct}%）"
fi

echo ""
echo "=== 9. 端口绑定 ==="
# 前端只该绑 127.0.0.1：平台里有凭据和扫描能力，不该对局域网开放
bind=$(docker ps --filter "name=redscope-frontend-1" --format '{{.Ports}}')
if echo "$bind" | grep -q "127.0.0.1:3000"; then
    ok "前端只绑本机（${bind}）"
elif echo "$bind" | grep -q "0.0.0.0:3000"; then
    warn "前端对全网开放（${bind}）—— 有凭据和扫描能力，建议改回 127.0.0.1"
else
    warn "前端端口绑定未知（${bind}）"
fi

echo ""
echo "================================================"
if [ $FAIL -eq 0 ] && [ $WARN -eq 0 ]; then
    echo -e "${GRN}全部通过${NC}"
    exit 0
elif [ $FAIL -eq 0 ]; then
    echo -e "${YEL}$WARN 项警告，$FAIL 项失败${NC} —— 可以跑，但建议处理警告"
    exit 0
else
    echo -e "${RED}$FAIL 项失败，$WARN 项警告${NC} —— 请先修复失败项"
    exit 1
fi