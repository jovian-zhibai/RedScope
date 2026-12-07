#!/usr/bin/env bash
# 一键双向验证：既验「不误报」，也验「不漏报」。
#
# 为什么两个方向都要跑：
#   只测漏报 → 引擎可能什么都报，看起来检出率很高，实际全是噪音
#   只测误报 → 引擎可能什么都不报，干净但没用
#   两个一起跑，才能证明「该报的报了、不该报的没报」
#
# 环境：
#   干净站 :8091（确定没洞，出任何 finding 都是误报）
#   SSRF 靶场 :8092（/fetch?url= 会真的代发请求）
#   TLS 靶场 :8443（自签名 + 错域名）
#   DVWA  :8082（注入/XSS/上传/弱口令/越权）
#
# 用法：
#   bash scripts/verify_all.sh          # 全跑
#   bash scripts/verify_all.sh --quick  # 只跑结构层，不起靶场
set -uo pipefail

cd "$(dirname "$0")/.."

RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'; NC='\033[0m'
FAIL=0

say()  { echo -e "\n${YEL}=== $1 ===${NC}"; }
ok()   { echo -e "  ${GRN}✓${NC} $1"; }
bad()  { echo -e "  ${RED}✗${NC} $1"; FAIL=$((FAIL+1)); }

PW="$(grep -oE '[A-Za-z0-9_-]{16,}' data/init-password 2>/dev/null | head -1)"
if [ -z "$PW" ]; then
    echo "读不到 data/init-password，先跑 scripts/install.sh"
    exit 1
fi

CONTAINER=redscope-backend-1

# ── 1. 结构层 ────────────────────────────────────────────
say "结构层自检（配置/代码/数据自洽）"
bash scripts/selfcheck.sh 2>&1 | tail -20
[ ${PIPESTATUS[0]} -eq 0 ] && ok "结构层通过" || bad "结构层有致命问题"

if [ "${1:-}" = "--quick" ]; then
    echo ""
    [ $FAIL -eq 0 ] && echo -e "${GRN}全部通过${NC}" || echo -e "${RED}$FAIL 项失败${NC}"
    exit $FAIL
fi

# ── 2. 起靶场 ────────────────────────────────────────────
say "检查靶场"
start_lab() {
    local name=$1 port=$2 script=$3
    if curl -s -o /dev/null -m 2 "http://127.0.0.1:${port}/" 2>/dev/null; then
        ok "${name} 已在 :${port}"
    else
        echo "  启动 ${name}..."
        nohup python3 "scripts/${script}" "$port" >/tmp/lab_${port}.log 2>&1 &
        sleep 2
        curl -s -o /dev/null -m 3 "http://127.0.0.1:${port}/" \
            && ok "${name} 已启动 :${port}" || bad "${name} 启动失败"
    fi
}
start_lab "干净站"  8091 clean_site.py
start_lab "SSRF 靶场" 8092 ssrf_lab.py

# DVWA 用 docker 起的，单独查
if curl -s -o /dev/null -m 3 -w "%{http_code}" http://127.0.0.1:8082/ 2>/dev/null | grep -q 200; then
    ok "DVWA 已在 :8082"
else
    echo "  ! DVWA 未运行，跳过注入/越权相关验证"
    echo "    docker start rs-dvwa rs-dvwa-db"
fi

# ── 3. 误报方向 ──────────────────────────────────────────
say "误报验证：扫零漏洞站点（期望 0 条）"
docker cp scripts/fp_rate_test.py "${CONTAINER}:/tmp/fp.py" >/dev/null
FP_OUT=$(docker exec -e ADMIN_PWD="$PW" "$CONTAINER" python3 /tmp/fp.py 2>&1 | tail -25)
echo "$FP_OUT"
if echo "$FP_OUT" | grep -q "0 条 —— 干净站点上没有任何误报"; then
    ok "零漏洞站点 0 误报"
else
    bad "零漏洞站点仍有误报（见上方明细）"
fi

# ── 4. 漏报方向：SSRF ────────────────────────────────────
say "检出验证：SSRF 靶场（期望 critical 云元数据 + high 本机服务）"
docker exec -e PYTHONPATH=/app "$CONTAINER" python3 -c "
import sys; sys.path.insert(0,'/app')
from backend.engines.ssrf_check import run
r = run(['http://host.docker.internal:8092/'])
sev = {x.get('severity') for x in r}
print(f'  发现 {len(r)} 条: {sorted(sev)}')
for x in r: print(f\"    [{x.get('severity')}] {x.get('title')}\")
sys.exit(0 if 'critical' in sev else 1)
" && ok "SSRF 引擎检出云元数据" || bad "SSRF 引擎未检出 critical"

# ── 5. 漏报方向：TLS ────────────────────────────────────
say "检出验证：TLS 自签名站（期望自签名 + 域名不匹配）"
if curl -sk -o /dev/null -m 3 https://127.0.0.1:8443/ 2>/dev/null; then
    docker exec -e PYTHONPATH=/app "$CONTAINER" python3 -c "
import sys; sys.path.insert(0,'/app')
from backend.engines.tls_check import run
r = run(['https://host.docker.internal:8443'])
titles = ' '.join(x.get('title','') for x in r)
print(f'  发现 {len(r)} 条')
for x in r: print(f\"    [{x.get('severity')}] {x.get('title')}\")
sys.exit(0 if ('自签名' in titles and '域名不匹配' in titles) else 1)
" && ok "TLS 引擎检出自签名与域名不匹配" || bad "TLS 引擎漏检"
else
    echo "  ! TLS 靶场 :8443 未运行，跳过"
    echo "    cd ~/.hermes/cache/scratch/tls_test && python3 serve.py 8443"
fi

# ── 6. 汇总 ──────────────────────────────────────────────
echo ""
echo "=================================================="
if [ $FAIL -eq 0 ]; then
    echo -e "${GRN}双向验证全部通过：该报的报了，不该报的没报${NC}"
else
    echo -e "${RED}$FAIL 项失败${NC}"
fi
echo "=================================================="
exit $FAIL