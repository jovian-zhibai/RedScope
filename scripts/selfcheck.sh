#!/usr/bin/env bash
# 跑结构层自检。退出码 0 = 全过，1 = 有致命问题。
#
# 为什么要包一层：自检脚本要读 /app 里的代码、要调 API、要有管理员口令，
# 这些在宿主机上都没有 —— 必须在 backend 容器里跑。
# 每次重建容器后 /tmp 里的脚本会消失，所以这里每次都重新拷。
set -uo pipefail

cd "$(dirname "$0")/.."

CONTAINER="${SELFCHECK_CONTAINER:-redscope-backend-1}"

if ! docker ps --format '{{.Names}}' | grep -q "^${CONTAINER}$"; then
    echo "容器 ${CONTAINER} 未运行"
    exit 1
fi

# 口令每次全新部署都会变，必须从文件读，不能写死
PW="$(grep -oE '[A-Za-z0-9_-]{16,}' data/init-password 2>/dev/null | head -1)"
if [ -z "$PW" ]; then
    echo "读不到 data/init-password —— 是不是还没部署？"
    exit 1
fi

docker cp scripts/selfcheck.py "${CONTAINER}:/tmp/selfcheck.py" >/dev/null
docker exec -e ADMIN_PWD="$PW" -e PYTHONPATH=/app \
    "$CONTAINER" python3 /tmp/selfcheck.py "$@"
rc=$?

# 把结果捞出来，方便定时任务直接读
docker cp "${CONTAINER}:/tmp/selfcheck.json" ./selfcheck.json >/dev/null 2>&1 || true

exit $rc