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
# 用非标准端口，避开宿主机自带的 postgres/redis（常见于开发机）
check_port 15432 "PostgreSQL"
check_port 16379 "Redis"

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

say "=== 5b. 扫描能力（引擎镜像 + 模板） ==="
# 这一段来自实际换机部署踩到的坑：容器都起来了、健康检查全绿，
# 但引擎镜像没拉、模板库是空的 —— 扫描会"成功完成，0 漏洞"。
# 这种假阴性比报错危险：用户会以为目标真的干净。
ENGINES="instrumentisto/nmap projectdiscovery/nuclei projectdiscovery/httpx projectdiscovery/subfinder sec32/dirsearch osodevops/wafw00f secsi/whatweb ayasechan/fscan"
missing=""
for img in $ENGINES; do
    if ! docker image inspect "$img:latest" >/dev/null 2>&1; then
        # 有些镜像没有 :latest tag（如 nuclei:v3.3.8），退一步按仓库名匹配
        if ! docker images --format '{{.Repository}}' 2>/dev/null | grep -qx "$img"; then
            missing="$missing $img"
        fi
    fi
done
if [ -n "$missing" ]; then
    bad "缺少引擎镜像:$missing"
    echo "      拉取示例（国内走镜像源）："
    echo "        docker pull docker.1ms.run/projectdiscovery/nuclei:v3.3.8"
    echo "        docker tag  docker.1ms.run/projectdiscovery/nuclei:v3.3.8 projectdiscovery/nuclei:v3.3.8"
    echo "      不拉也能起服务，但扫描会静默返回 0 结果。"
else
    ok "8 个引擎镜像齐全"
fi

# 镜像「存在」不等于「能用」：从别的架构机器 docker save 过来的镜像，
# tag 在但 layer 残缺，pull 会说 "up to date"，要到 run 才报 apply layer error。
# 判断不能只看体积 —— nmap 镜像本来只有 61MB，正常得很。
# 所以对全部引擎做一次「能不能跑」的实测。
can_run() {
    local img="$1" probe="$2"
    docker image inspect "$img" >/dev/null 2>&1 || return 0   # 不存在已在上文报过
    if docker run --rm --entrypoint sh "$img" -c "$probe" >/dev/null 2>&1; then
        return 0
    fi
    bad "$img 存在但跑不起来（layer 残缺或架构不符）"
    echo "      修：docker rmi -f $img && docker pull --platform linux/amd64 $img"
}
can_run projectdiscovery/nuclei:v3.3.8 "nuclei -version"
can_run instrumentisto/nmap:latest "nmap --version"
can_run projectdiscovery/httpx:v1.6.9 "httpx -version"
# dirsearch 镜像里没有 PATH 上的 dirsearch 命令，工具本体在 /home/dirsearch/
can_run sec32/dirsearch:latest "python3 /home/dirsearch/dirsearch.py --help"
ok "引擎镜像可用性检查完成"

# nuclei 模板库：空模板 = 扫了但什么都发现不了
tpl_vols=$(docker volume ls --format '{{.Name}}' 2>/dev/null | grep -E 'nuclei.?templates' || true)
if [ -z "$tpl_vols" ]; then
    warn "未找到 nuclei 模板 volume（首次扫描时 nuclei 会自行下载，国内可能失败）"
else
    tpl_ok=0
    for v in $tpl_vols; do
        cnt=$(docker run --rm -v "$v":/t --entrypoint sh alpine:latest -c 'ls /t 2>/dev/null | wc -l' 2>/dev/null || echo 0)
        if [ "${cnt:-0}" -gt 5 ]; then
            ok "模板 volume $v 有内容（${cnt} 项）"
            tpl_ok=1
        else
            warn "模板 volume $v 是空的 —— nuclei 将无模板可跑"
        fi
    done
    [ "$tpl_ok" -eq 0 ] && warn "所有模板 volume 都是空的，先跑一次 nuclei -update-templates"
fi

# docker 组 GID vs scan-runner 的 group_add
# scan-runner 靠 group_add 拿到 docker.sock 的访问权。原生 Linux 上 compose
# 里写死 GID，换台机器 docker 组 GID 不是 1001 就会连不上 daemon
# （/health 仍返回 200，但扫描全失败）。
# Docker Desktop / OrbStack 不适用：宿主侧 socket 属 daemon 组或由虚拟机
# 转发，但容器内看到的是 root:root，group_add "0" 就是对的。
is_desktop=0
if docker info 2>/dev/null | grep -qiE "docker desktop|desktop-linux|orbstack"; then
    is_desktop=1
fi
if [ -S /var/run/docker.sock ] && [ "$is_desktop" -eq 0 ]; then
    sock_gid=$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || echo "")
    compose_gid=$(grep -A2 'group_add' docker-compose.yml 2>/dev/null | grep -oE '"[0-9]+"' | tr -d '"' | head -1)
    if [ -n "$sock_gid" ] && [ -n "$compose_gid" ]; then
        if [ "$sock_gid" = "$compose_gid" ]; then
            ok "docker.sock GID(${sock_gid}) 与 compose group_add 一致"
        else
            bad "docker.sock GID=${sock_gid}，但 compose group_add=${compose_gid}"
            echo "      scan-runner 会连不上 daemon（/health 仍 200，扫描全失败）"
            echo "      修：把 docker-compose.yml 里 group_add 改成 \"${sock_gid}\""
        fi
    fi
elif [ "$is_desktop" -eq 1 ]; then
    ok "Docker Desktop 环境，跳过 docker 组 GID 比对"
fi

say "=== 5c. 代理（可选） ==="
# WSL2 / 容器环境常需要代理才能拉镜像。daemon 级代理要改 systemd 配置，
# 客户端级只需环境变量 —— 两种都提一句，避免现场卡在拉取上。
if [ -n "${HTTP_PROXY:-}${HTTPS_PROXY:-}" ]; then
    ok "当前 shell 有代理设置"
else
    warn "当前 shell 无代理（若镜像拉取超时，配 HTTP_PROXY/HTTPS_PROXY 或加镜像加速源）"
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
