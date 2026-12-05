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

    def to_dict(self) -> dict:
        return {
            "name": self.name, "display_name": self.display_name,
            "description": self.description, "image": self.image,
            "ports": self.ports, "expected_engine": self.expected_engine,
            "expected_finding": self.expected_finding,
            "severity": self.severity, "cve": self.cve, "tags": self.tags,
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
        ports=[6379],
        expected_engine="nuclei",
        expected_finding="redis unauth",
        severity="critical",
        tags=["unauth", "database"],
    ),
    "weak-basic-auth": Lab(
        name="weak-basic-auth",
        display_name="HTTP 基础认证弱口令",
        description="用 admin/admin 保护的目录。用来验证凭据类检测与爆破链路。",
        image="redscope/lab-basicauth:latest",
        ports=[8090],
        expected_engine="nuclei",
        expected_finding="default login",
        severity="high",
        tags=["weak-credential"],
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
        detach=True,
        network_mode="host",
        mem_limit="256m",
        cpu_count=1,
        # 靶场是故意有洞的，绝不能让它拿到宿主机能力
        cap_drop=["ALL"],
        read_only=False,
        auto_remove=False,
        labels={"redscope.lab": lab_name},
    )

    # 等端口真正可连（最多 20 秒），否则调用方立刻扫描会连不上
    import socket
    deadline = time.time() + 20
    ready_port = None
    while time.time() < deadline:
        for p in lab.ports:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=1):
                    ready_port = p
                    break
            except OSError:
                continue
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
