"""本地靶场：一键起一个已知有漏洞的环境，用来验证扫描链路真的能打出东西。

为什么需要这个：
扫客户资产之前，得先证明「我这套工具确实能发现漏洞」而不是「跑完了没报错」。
靶场是可控的——漏洞是我们自己埋的，扫描器报出来才算数，报不出来就是链路有问题。

设计取舍
- 不用 vulhub 那套镜像：绝大多数只有 amd64，Mac(arm64) 上走 Rosetta，
  起得慢、还容易在多层代理下出怪问题。这里用自建的小镜像（Dockerfile 在
  labs/ 下），几十 MB，跨架构，秒起。
- 只允许白名单靶场：接口按名字查表，不接受任意镜像/命令，避免这功能变成
  「借平台起任意容器」的后门。
- 靶场容器和扫描容器同一网络模型（host），这样扫描器用 127.0.0.1 就能打，
  不依赖内网 DNS，也方便现场 demo。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

# ── 靶场定义 ────────────────────────────────────────────────────────────
# 每个靶场声明：起什么镜像、暴露哪些端口、预期被哪类引擎发现。
# expected 是「验收标准」，不是描述文案 —— 用来判断扫描链路是否有效。

@dataclass
class Lab:
    name: str
    display_name: str
    description: str
    image: str
    ports: list[int]
    expected_engine: str
    expected_finding: str
    severity: str = "high"
    cve: str | None = None
    tags: list[str] = field(default_factory=list)
    # 有些官方镜像的 entrypoint 需要降权（setpriv/su-exec），cap_drop=ALL 会
    # 把 SETUID/SETGID 一起干掉，表现是容器起来就 exit 127
    # （日志：setpriv: setresuid failed: Operation not permitted）。
    caps: list[str] = field(default_factory=list)
    # 需要改默认命令时用（例如 redis 换端口）
    cmd: list[str] | None = None
    # 服务协议：http 用 http://host:port 作目标，tcp 直接给 host:port。
    # 原来一律套 http://，导致 Redis 靶场被当网页扫，永远 0 检出。
    protocol: str = "http"
    # 验证方式：nuclei = 走扫描引擎；http_auth = 平台内置的弱认证探测。
    # 裸 HTTP Basic Auth 没有任何 nuclei 模板覆盖（实测扫遍 http/ 只命中
    # default-logins，那是表单登录），必须用自己的探测。
    verify_mode: str = "nuclei"
    auth_creds: dict | None = None

    def to_dict(self) -> dict:
        return {
            "name": self.name, "display_name": self.display_name,
            "description": self.description, "image": self.image,
            "ports": self.ports, "expected_engine": self.expected_engine,
            "expected_finding": self.expected_finding,
            "severity": self.severity, "cve": self.cve, "tags": self.tags,
            "caps": self.caps, "cmd": self.cmd, "protocol": self.protocol,
            "verify_mode": self.verify_mode,
        }


LABS: dict[str, Lab] = {
    "dir-listing": Lab(
        name="dir-listing",
        display_name="目录列表暴露",
        description="一个开了目录浏览的静态站点，根目录下放了 .git/config 和备份文件。"
                    "nuclei 的 exposures 模板组应当命中。",
        image="redscope/lab-dirlisting:latest",
        ports=[8089],
        expected_engine="nuclei",
        expected_finding="exposed git config / directory listing",
        severity="medium",
        tags=["exposure", "misconfig"],
    ),
    "redis-unauth": Lab(
        name="redis-unauth",
        display_name="Redis 未授权访问",
        description="无密码 Redis，公网端口直连即可读写。nmap 能识别服务，"
                    "nuclei 的 redis 模板组应当命中未授权。",
        image="redis:7-alpine",
        # 6379 被 RedScope 自己的 redis 占用（compose 里映射了
        # 127.0.0.1:6379:6379），靶场用 6380，避免 bind: Address in use
        ports=[6380],
        expected_engine="nuclei",
        expected_finding="redis unauth",
        severity="critical",
        tags=["unauth", "database"],
        caps=["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE"],
        cmd=["redis-server", "--port", "6380"],
        protocol="tcp",
    ),
    "weak-basic-auth": Lab(
        name="weak-basic-auth",
        display_name="HTTP 基础认证弱口令",
        description="用 admin/admin 保护的目录。用来验证凭据类检测与爆破链路。",
        image="redscope/lab-basicauth:latest",
        ports=[8090],
        expected_engine="builtin",
        expected_finding="default login",
        severity="high",
        tags=["weak-credential"],
        # 裸 Basic Auth 没有 nuclei 模板覆盖，用平台内置探测
        verify_mode="http_auth",
        auth_creds={"admin": "admin"},
    ),
}


def list_labs() -> list[dict]:
    return [lab.to_dict() for lab in LABS.values()]


def get_lab(name: str) -> Lab | None:
    return LABS.get(name)


# ── 运行状态 ────────────────────────────────────────────────────────────
# 通过 docker SDK 直接拉起（scan-runner 已有 docker.sock，这里在 backend 侧
# 通过它代理）。为了不让 backend 持有 docker 句柄，统一走 scan-runner 的
# /labs 接口转发。

LAB_CONTAINER_PREFIX = "redscope-lab-"


def container_name(lab_name: str) -> str:
    return f"{LAB_CONTAINER_PREFIX}{lab_name}"


def lab_status(client, lab_name: str) -> dict:
    """查询靶场当前状态。client 是 docker SDK 的 client。"""
    cname = container_name(lab_name)
    try:
        c = client.containers.get(cname)
        c.reload()
        return {
            "name": lab_name,
            "state": c.status,          # running / exited / created
            "ports": LABS.get(lab_name).ports if lab_name in LABS else [],
            "started_at": (c.attrs.get("State") or {}).get("StartedAt"),
        }
    except Exception:
        return {"name": lab_name, "state": "not_created", "ports": LABS.get(lab_name).ports if lab_name in LABS else []}


def start_lab(client, lab_name: str) -> dict:
    """起靶场。已存在就复用（幂等），避免重复 up 产生一堆容器。"""
    lab = LABS.get(lab_name)
    if not lab:
        raise ValueError(f"未知靶场: {lab_name}")

    cname = container_name(lab_name)
    # 先看是否已有同名容器
    try:
        existing = client.containers.get(cname)
        existing.reload()
        if existing.status == "running":
            return {"status": "already_running", "container": cname, "ports": lab.ports}
        existing.start()
        existing.reload()
        return {"status": "restarted", "container": cname, "ports": lab.ports}
    except Exception:
        pass

    # 端口映射：容器内端口 -> 宿主同名端口（host 网络下直接就是本机端口）
    container = client.containers.run(
        image=lab.image,
        name=cname,
        command=lab.cmd,
        detach=True,
        network_mode="host",
        mem_limit="256m",
        cpu_count=1,
        # 靶场是故意有洞的，绝不能让它拿到宿主机能力
        cap_drop=["ALL"],
        # 只放开该靶场声明需要的能力，其余照旧全禁
        cap_add=list(lab.caps) if lab.caps else None,
        read_only=False,
        auto_remove=False,
        labels={"redscope.lab": lab_name},
    )

    # 等端口真正可连（最多 20 秒），否则调用方立刻扫描会连不上。
    # 注意用 host.docker.internal 而不是 127.0.0.1：scan-runner 自己在 compose
    # 网络里，它的 127.0.0.1 是容器自身；靶场是用 network_mode=host 起的，
    # 端口暴露在宿主机上。用 127.0.0.1 会永远探测失败（明明起来了却报
    # started_not_ready）。
    import socket
    probe_hosts = ["host.docker.internal", "127.0.0.1"]
    deadline = time.time() + 25
    ready_port = None
    while time.time() < deadline:
        for ph in probe_hosts:
            for port in lab.ports:
                try:
                    with socket.create_connection((ph, port), timeout=1.5):
                        ready_port = port
                        break
                except OSError:
                    continue
            if ready_port:
                break
        if ready_port:
            break
        time.sleep(0.5)

    container.reload()
    return {
        "status": "started" if ready_port else "started_not_ready",
        "container": cname,
        "container_id": container.id[:12],
        "ports": lab.ports,
        "ready_port": ready_port,
        "wait_seconds": round(20 - max(0, deadline - time.time()), 1),
    }


def stop_lab(client, lab_name: str, remove: bool = True) -> dict:
    lab = LABS.get(lab_name)
    if not lab:
        raise ValueError(f"未知靶场: {lab_name}")
    cname = container_name(lab_name)
    try:
        c = client.containers.get(cname)
    except Exception:
        return {"status": "not_found", "container": cname}

    try:
        c.stop(timeout=5)
    except Exception:
        pass
    if remove:
        try:
            c.remove(force=True)
        except Exception:
            pass
    return {"status": "stopped", "container": cname, "removed": remove}
