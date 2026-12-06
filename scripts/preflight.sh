#!/usr/bin/env bash
# 部署前体检：在客户现场装之前先跑这个，把「装完才发现不行」的问题提前暴露。
#
# 用法：bash scripts/preflight.sh
# 退出码 0 = 可以装；1 = 有阻断项（必须先解决）
set -u

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; BOLD=$'\033[1m'; NC=$'\033[0m'
BLOCK=0
WARN=0

ok()   { printf '%s  ✓ %s%s\n' "$GREEN" "$1" "$NC"; }
bad()  { printf '%s  ✗ %s%s\n' "$RED" "$1" "$NC"; BLOCK=$((BLOCK+1)); }
warn() { printf '%s  ! %s%s\n' "$YELLOW" "$1" "$NC"; WARN=$((WARN+1)); }
say()  { printf '\n%s%s%s\n' "$BOLD" "$1" "$NC"; }

cd "$(dirname "$0")/.." || exit 1

say "=== 1. 基础依赖 ==="
if command -v docker >/dev/null 2>&1; then
    ok "docker $(docker --version 2>/dev/null | awk '{print $3}' | tr -d ,)"
else
    bad "缺少 docker"
fi

if docker compose version >/dev/null 2>&1; then
    ok "docker compose v2"
else
    bad "缺少 docker compose v2（v1 的 docker-compose 不兼容本项目的 compose 文件）"
fi

if docker info >/dev/null 2>&1; then
    ok "docker daemon 可达"
else
    bad "docker daemon 不可达（检查服务是否启动 / 当前用户是否在 docker 组）"
fi

say "=== 2. 端口占用 ==="
check_port() {
    local port="$1" name="$2"
    if ! lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
        ok "${port} 空闲（${name}）"
        return
    fi

    # 端口被占时先判断是不是本项目自己的容器 —— 已经部署过的机器重跑体检，
    # 把自家服务当冲突会给出错误结论，让人误以为部署不了。
    local owners
    owners=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E ":$port->" || true)
    if [ -n "$owners" ]; then
        ok "${port} 由本项目容器占用（${name}，已部署）"
        echo "      $(echo "$owners" | awk '{print $1}')"
        return
    fi

    bad "${port} 被其他程序占用（${name} 需要）"
    lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | tail -n +2 | awk '{print "      占用进程: "$1" pid="$2}'
}
check_port 8000 "后端"
check_port 3000 "前端"
check_port 9090 "scan-runner"
check_port 5432 "PostgreSQL"
check_port 6379 "Redis"

say "=== 3. 配置 ==="
if [ -f .env ]; then
    ok ".env 存在"
    # 关键项不能是占位符
    # 数据库口令可能写成 POSTGRES_PASSWORD，也可能埋进 DATABASE_URL，
    # 两种都接受，避免误报
    if ! grep -qE "^(DB_PASSWORD|POSTGRES_PASSWORD|DATABASE_URL)=" .env 2>/dev/null; then
        bad ".env 缺少数据库口令（DB_PASSWORD）"
    else
        ok ".env 已配置数据库口令"
    fi
    for key in SECRET_KEY REDIS_PASSWORD; do
        val=$(grep -E "^${key}=" .env 2>/dev/null | head -1 | cut -d= -f2-)
        if [ -z "$val" ]; then
            bad ".env 缺少 $key"
        elif echo "$val" | grep -qiE "changeme|your_|placeholder|xxx"; then
            bad ".env 的 $key 还是占位符，必须改成随机值"
        else
            ok ".env 的 $key 已配置"
        fi
    done
else
    bad "缺少 .env（cp .env.example .env 后填写）"
fi

say "=== 4. 磁盘与内存 ==="
avail_gb=$(df -g . 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "${avail_gb:-}" ] && [ "$avail_gb" -lt 20 ] 2>/dev/null; then
    warn "可用磁盘 ${avail_gb}GB，建议 ≥ 20GB（扫描器镜像 + 报告产物）"
else
    ok "磁盘可用 ${avail_gb:-?}GB"
fi

if command -v sysctl >/dev/null 2>&1; then
    mem_gb=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1024 / 1024 / 1024 ))
elif [ -f /proc/meminfo ]; then
    mem_gb=$(( $(awk '/MemTotal/ {print int($2/1024/1024)}' /proc/meminfo) ))
else
    mem_gb=0
fi
if [ "${mem_gb:-0}" -gt 0 ] && [ "$mem_gb" -lt 8 ] 2>/dev/null; then
    warn "内存 ${mem_gb}GB，并发扫描建议 ≥ 8GB"
else
    ok "内存 ${mem_gb:-?}GB"
fi

say "=== 5. 镜像源 ==="
# 国内现场常被 registry 白名单拦住，提前暴露
mirror_count=$(docker info 2>/dev/null | grep -A5 "Registry Mirrors" | grep -c "http" || true)
if [ "${mirror_count:-0}" -gt 0 ]; then
    ok "已配置 ${mirror_count} 个镜像加速源"
else
    warn "未配置镜像加速源，拉取 projectdiscovery/* 等大镜像可能超时"
fi

say "=== 6. 构建能力 ==="
# 本项目已知问题：buildkit 在部分环境静默失败，必须用 DOCKER_BUILDKIT=0
ok "构建时务必使用 DOCKER_BUILDKIT=0（README 有说明）"

say ""
say "════════════════════════════════════════"
if [ "$BLOCK" -gt 0 ]; then
    printf '%s阻断项 %d 个，警告 %d 个 —— 先解决阻断项再部署%s\n' "$RED" "$BLOCK" "$WARN" "$NC"
    exit 1
elif [ "$WARN" -gt 0 ]; then
    printf '%s可以部署，但有 %d 条警告%s\n' "$YELLOW" "$WARN" "$NC"
    exit 0
else
    printf '%s体检通过，可以部署%s\n' "$GREEN" "$NC"
    exit 0
fi
