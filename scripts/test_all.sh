#!/usr/bin/env bash
# 全量端到端测试。所有脚本都是打真实服务的，不 mock。
#
# 前置：make up 之后 6 个容器都在跑。
# 用法：bash scripts/test_all.sh  或  make test
set -u

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; BOLD=$'\033[1m'; NC=$'\033[0m'
cd "$(dirname "$0")/.." || exit 1

FAILED=()
SKIPPED=()

say() { printf '%s%s%s\n' "$BOLD" "$1" "$NC"; }
ok()  { printf '%s  ✓ %s%s\n' "$GREEN" "$1" "$NC"; }
bad() { printf '%s  ✗ %s%s\n' "$RED" "$1" "$NC"; FAILED+=("$1"); }

# ── 前置检查 ───────────────────────────────────────────────────────────
say "=== 前置检查 ==="

if ! curl -sf -m 5 http://127.0.0.1:8000/api/health > /dev/null 2>&1; then
    bad "后端不可达（http://127.0.0.1:8000）—— 先 make up"
    printf '\n后端没起来，后面全部无法执行。\n'
    exit 1
fi
ok "后端健康"

if curl -sf -m 5 http://127.0.0.1:9090/health > /dev/null 2>&1; then
    ok "scan-runner 健康"
else
    bad "scan-runner 不可达（http://127.0.0.1:9090）—— 扫描引擎测试会失败"
fi

if [ ! -f data/init-password ]; then
    bad "缺少 data/init-password，测试无法登录"
    exit 1
fi
ok "初始密码文件存在"

# ── 统一登录一次，各脚本复用 ───────────────────────────────────────────
# 每个脚本各登一次会触发 auth 限流（5 次/60 秒），后面的套件全部登录失败，
# 表现成一片 FAIL。这里登录一次，通过 RS_TEST_TOKEN 传给所有脚本。
RS_TEST_TOKEN=$(python3 - <<'PYEOF'
import json, re, urllib.request
pwd = re.search(r"密码:\s*(\S+)", open("data/init-password", encoding="utf-8").read()).group(1)
r = urllib.request.Request(
    "http://127.0.0.1:8000/api/v1/auth/login",
    data=json.dumps({"username": "admin", "password": pwd}).encode(),
    method="POST",
)
r.add_header("Content-Type", "application/json")
with urllib.request.urlopen(r, timeout=20) as resp:
    print(json.loads(resp.read())["access_token"])
PYEOF
)
if [ -z "${RS_TEST_TOKEN:-}" ]; then
    bad "统一登录失败，后续套件无法执行"
    exit 1
fi
export RS_TEST_TOKEN
ok "统一登录（各套件复用 token）"

# ── 逐套跑 ─────────────────────────────────────────────────────────────
run_suite() {
    local name="$1"; shift
    say ""
    say "=== $name ==="
    # 注意：不能写成 `if "$@" | tail`，管道退出码取的是 tail 的（永远 0），
    # 脚本失败了也会打 ✓。必须先捕获真实退出码，再截断输出。
    local out rc
    out=$("$@" 2>&1)
    rc=$?
    printf '%s\n' "$out" | tail -n 40
    if [ $rc -eq 0 ]; then
        ok "$name"
    else
        bad "$name"
    fi
    # token 已共享，理论上不用等；留 1 秒避免请求过于密集
    sleep 1
}

run_suite "冒烟测试（33 项）"        python3 scripts/e2e_smoke.py
run_suite "任务状态诚实性"          python3 scripts/verify_scan_status.py
run_suite "报告生成与导出"          python3 scripts/test_reports.py
run_suite "基线与知识库"            python3 scripts/test_baseline_knowledge.py
run_suite "作战模块（会话/凭据/截图/模板）" python3 scripts/test_ops.py
run_suite "导入导出"                python3 scripts/test_import_export.py
run_suite "写操作（改/删/批量/越权）"   python3 scripts/test_write_ops.py

# 引擎：只跑本地有镜像的，缺镜像的明确跳过而不是假装失败
say ""
say "=== 扫描引擎 ==="
AVAILABLE=()
for pair in "nmap:instrumentisto/nmap:7.95" \
            "httpx:projectdiscovery/httpx:v1.6.9" \
            "nuclei:projectdiscovery/nuclei:v3.3.8" \
            "subfinder:projectdiscovery/subfinder:v2.6.7" \
            "dirsearch:sec32/dirsearch:latest" \
            "wafw00f:osodevops/wafw00f:latest" \
            "whatweb:secsi/whatweb:latest" \
            "fscan:ayasechan/fscan:latest"; do
    engine="${pair%%:*}"
    image="${pair#*:}"
    if docker image inspect "$image" > /dev/null 2>&1; then
        AVAILABLE+=("$engine")
    else
        SKIPPED+=("$engine（缺镜像 $image）")
    fi
done

if [ ${#AVAILABLE[@]} -eq 0 ]; then
    bad "没有任何可用的扫描镜像"
else
    printf '  可用: %s\n' "${AVAILABLE[*]}"
    if python3 scripts/test_engines.py "${AVAILABLE[@]}" 2>&1 | tail -n 30; then
        ok "扫描引擎（${#AVAILABLE[@]} 个）"
    else
        bad "扫描引擎（部分失败，详见上方输出）"
    fi
fi

# ── 汇总 ───────────────────────────────────────────────────────────────
say ""
say "════════════════════════════════════════"
if [ ${#FAILED[@]} -eq 0 ]; then
    printf '%s全部通过%s\n' "$GREEN" "$NC"
else
    printf '%s失败 %d 项:%s\n' "$RED" "${#FAILED[@]}" "$NC"
    for f in "${FAILED[@]}"; do printf '  - %s\n' "$f"; done
fi
if [ ${#SKIPPED[@]} -ne 0 ]; then
    printf '%s跳过 %d 个引擎（镜像不可用）:%s\n' "$YELLOW" "${#SKIPPED[@]}" "$NC"
    for s in "${SKIPPED[@]}"; do printf '  - %s\n' "$s"; done
fi
say "════════════════════════════════════════"

[ ${#FAILED[@]} -eq 0 ]
