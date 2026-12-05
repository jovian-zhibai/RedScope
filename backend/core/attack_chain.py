"""攻击链推导（规则引擎，不依赖 LLM）。

原来的实现把这件事整个交给 LLM，没配 API Key 就返回「AI 助手未配置」，
还照样创建一条 AttackChain 记录 —— 用户点一下，界面上多了一条名为
「AI 推导攻击链」的空记录。这不是功能，是占位符。

这里改成纯规则推导，输出结构化图（nodes + edges），前端可以直接渲染：

    入口（暴露面）→ 突破口（高危漏洞）→ 立足点（已控主机）→ 横向（复用凭据）

规则来自渗透现场的实际打法，不追求「像 AI」，只追求每一步都说得清
依据、可核对、可复现。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# 每种漏洞在攻击链里担任的角色，以及它要求的「前置条件」
ENTRY_WEB_PORTS = {80, 443, 8000, 8080, 8088, 8443, 9000, 3000, 5000, 8888}
CRITICAL_TYPES = {"rce", "sqli", "ssrf", "deserialization", "file_upload", "auth_bypass"}
ACCESS_TYPES = {"ssh_key", "weak_password", "credential_leak", "default_credential", "info_leak"}
LATERAL_TYPES = {"weak_password", "credential_leak", "smb_relay", "pass_the_hash", "kerberoast"}


@dataclass
class Node:
    id: str
    kind: str          # entry / target / foothold / lateral / impact
    label: str
    detail: str = ""
    severity: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind, "label": self.label,
            "detail": self.detail, "severity": self.severity,
            "evidence": self.evidence,
        }


@dataclass
class Edge:
    source: str
    target: str
    label: str
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"from": self.source, "to": self.target,
                "label": self.label, "rationale": self.rationale}


def build_attack_chain(
    findings: list[dict],
    assets: list[dict],
    hosts: list[dict],
    credentials: list[dict] | None = None,
) -> dict[str, Any]:
    """按规则从现有数据推导攻击链，返回 {nodes, edges, summary, confidence}。

    没有数据时返回空图而不是编内容 —— 空图是诚实的，编出来的路径会
    让测试人员照着一条不存在的路走。
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    seen: set[str] = set()

    def add_node(n: Node) -> None:
        if n.id not in seen:
            seen.add(n.id)
            nodes.append(n)

    # ── 1. 入口：暴露的 Web 服务 ──────────────────────────────
    web_entries = []
    for a in assets:
        port = a.get("port")
        if isinstance(port, int) and port in ENTRY_WEB_PORTS:
            nid = f"entry-{a.get('host')}-{port}"
            add_node(Node(
                id=nid, kind="entry",
                label=f"{a.get('host')}:{port}",
                detail=f"{a.get('server') or 'Web 服务'}"
                       + (f" / {a.get('application')}" if a.get("application") else ""),
            ))
            web_entries.append({"id": nid, "host": a.get("host"), "port": port})

    # ── 2. 突破口：高危漏洞 ──────────────────────────────────
    exploitable = []
    for f in findings:
        sev = (f.get("severity") or "").lower()
        vtype = (f.get("vuln_type") or "").lower()
        if sev not in ("critical", "high") and vtype not in CRITICAL_TYPES:
            continue
        nid = f"vuln-{f['id']}"
        add_node(Node(
            id=nid, kind="target",
            label=f.get("title") or f"漏洞 #{f['id']}",
            detail=f.get("description") or "",
            severity=sev,
            evidence=[f"vuln_type={vtype}"] if vtype else [],
        ))
        exploitable.append({"id": nid, "severity": sev, "vtype": vtype, "asset_id": f.get("asset_id")})

        # 能关联到入口的就连边。
        # 注意：入口通常只有一个，但不要 break —— 多入口场景要全连，
        # 否则只画出一条线，看起来像其它入口没被利用。
        if web_entries:
            for e in web_entries:
                edges.append(Edge(
                    source=e["id"], target=nid,
                    label="可利用",
                    rationale=f"入口 {e['host']}:{e['port']} 上存在 {sev} 级 {vtype or '问题'}",
                ))

    # ── 3. 立足点：已控主机 ──────────────────────────────────
    footholds = []
    for h in hosts:
        nid = f"foothold-{h.get('ip')}"
        add_node(Node(
            id=nid, kind="foothold",
            label=h.get("ip") or "未知主机",
            detail=f"{h.get('hostname') or ''} 权限: {h.get('access_level') or '未知'}".strip(),
        ))
        footholds.append({"id": nid, "ip": h.get("ip"), "level": h.get("access_level")})

    # 漏洞 → 立足点（按 IP 关联）
    for h in footholds:
        for f in findings:
            tgt = str(f.get("target") or "")
            if h["ip"] and h["ip"] in tgt:
                vid = f"vuln-{f['id']}"
                if vid in seen:
                    edges.append(Edge(
                        source=vid, target=h["id"],
                        label="利用成功",
                        rationale=f"通过「{f.get('title')}」获得 {h['level'] or '访问'} 权限",
                    ))

    # ── 4. 横向：凭据复用 ────────────────────────────────────
    reuse = [c for c in (credentials or []) if (c.get("reuse_count") or 0) > 0]
    for h in footholds:
        for c in reuse:
            hid = f"lateral-{c.get('id')}"
            add_node(Node(
                id=hid, kind="lateral",
                label=f"凭据复用（{c.get('username') or '未知账号'}）",
                detail=f"同一口令出现在 {c.get('reuse_count')} 处: "
                       + ", ".join(str(x) for x in (c.get("reuse_hosts") or [])[:5]),
                severity="high",
            ))
            edges.append(Edge(
                source=h["id"], target=hid,
                label="可横向",
                rationale="已控主机上存在可复用的凭据",
            ))

    # ── 汇总 ────────────────────────────────────────────────
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    top = max((severity_rank.get((f.get("severity") or "").lower(), 0) for f in findings), default=0)
    combined = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}[top]

    if not nodes:
        summary = "当前项目没有可推导的攻击链：需要至少一个暴露服务、一个高危漏洞或一台已控主机。"
        confidence = "none"
    else:
        chains = (len(web_entries) > 0) + (len(exploitable) > 0) + (len(footholds) > 0) + (len(reuse) > 0)
        confidence = "high" if chains >= 3 else ("medium" if chains == 2 else "low")
        steps = []
        if web_entries:
            steps.append(f"{len(web_entries)} 个暴露入口")
        if exploitable:
            steps.append(f"{len(exploitable)} 个可利用漏洞")
        if footholds:
            steps.append(f"{len(footholds)} 台已控主机")
        if reuse:
            steps.append(f"{len(reuse)} 组可复用凭据")
        summary = " → ".join(steps) + "。"

    return {
        "nodes": [n.to_dict() for n in nodes],
        "edges": [e.to_dict() for e in edges],
        "summary": summary,
        "combined_severity": combined,
        "confidence": confidence,
        "source": "rule_engine",   # 明确标注不是模型生成的
    }


def render_text(chain: dict) -> str:
    """把人读的文本版本也生成出来，报告里要用。"""
    if not chain["nodes"]:
        return chain["summary"]
    lines = [f"攻击链推导（规则引擎，置信度 {chain['confidence']}）：", ""]
    order = {"entry": 0, "target": 1, "foothold": 2, "lateral": 3, "impact": 4}
    for n in sorted(chain["nodes"], key=lambda x: order.get(x["kind"], 9)):
        tag = {"entry": "入口", "target": "突破口", "foothold": "立足点",
               "lateral": "横向", "impact": "影响"}.get(n["kind"], n["kind"])
        lines.append(f"[{tag}] {n['label']}" + (f" —— {n['detail']}" if n.get("detail") else ""))
    if chain["edges"]:
        lines.append("")
        lines.append("路径：")
        for e in chain["edges"]:
            lines.append(f"  {e['from']} → {e['to']}（{e['label']}）")
    return "\n".join(lines)
