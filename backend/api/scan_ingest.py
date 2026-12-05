"""工具结果 → 漏洞条目（闭环最后一段）。

七个工具现在都是"扫完看一眼就走"，结果不落库。这个模块把扫描结果转成 Finding，
带取证、带去重，直接进复测流程——一个项目从扫描到报告才不用人手动抄。

设计取舍：
- 转换逻辑放在后端，前端只传「哪个工具 + 原始 payload + 选中第几条」，
  这样以后加工具只改一处。
- 每个工具的结果粒度不同：AI 暴露面一条命中一个漏洞，但日志分析按「规则+IP」聚合
  （一条注入日志一条漏洞会让报告变成几千条噪音）。
- 去重用 title+vuln_type 的 hash，重复导入同一个扫描结果不会翻倍。
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.rbac import require_project
from backend.database import get_db
from backend.models.finding import Finding

router = APIRouter()


class IngestRequest(BaseModel):
    source: str = Field(..., description="ai_scan | log_analysis | api_diff | mobile_scan | cicd")
    payload: dict = Field(..., description="工具返回的原始结果")
    selected: list[int] | None = Field(None, description="只导入这些下标的条目；留空=全部")


def _h(title: str, vuln_type: str) -> str:
    return hashlib.sha256(f"{vuln_type}|{title}".encode()).hexdigest()[:32]


# ── AI 暴露面 ──
def convert_ai_scan(payload: dict, selected: list[int] | None) -> list[dict]:
    out = []
    items = payload.get("items") or []
    # 同一 host:port 的 Ollama 与 Ollama API 会各命中一条，合并成一条
    merged: dict[str, dict] = {}
    for it in items:
        key = f"{it['host']}:{it['port']}"
        if key in merged:
            merged[key]["verify"] = merged[key].get("verify") or it.get("verify_path")
            continue
        merged[key] = dict(it)
    picked = list(merged.values())
    if selected is not None:
        picked = [p for i, p in enumerate(picked) if i in selected]

    for it in picked:
        svc, host, port = it["service"], it["host"], it["port"]
        url = f"http://{host}:{port}{it.get('verify_path') or '/'}"
        out.append({
            "title": f"{svc} 服务未授权访问（{host}:{port}）",
            "vuln_type": "exposure",
            "severity": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}.get(it["level"], "medium"),
            "description": it.get("risk") or f"{svc} 对外暴露且未启用认证。",
            "detail": f"RedScope AI 暴露面扫描命中 {svc}，端口 {port}，指纹命中方式：{it.get('matched_by')}。",
            "solution": "将该服务绑定到 127.0.0.1 或置于带认证的反向代理之后；如确需对外，至少启用访问令牌并限制来源 IP。",
            "evidence": {"items": [{
                "type": "scan",
                "curl": f"curl -i {url}",
                "response": it.get("evidence", ""),
                "note": f"{svc} 指纹命中（{it.get('matched_by')}）",
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }]},
        })
    return out


# ── 日志分析 ──
def convert_log_analysis(payload: dict, selected: list[int] | None) -> list[dict]:
    """按「规则 + 来源 IP」聚合，一条规则一个 IP 一条漏洞。"""
    hits = payload.get("hits") or []
    groups: dict[tuple[str, str], list[dict]] = {}
    for h in hits:
        groups.setdefault((h["rule"], h["ip"]), []).append(h)

    out = []
    keys = list(groups.keys())
    if selected is not None:
        keys = [k for i, k in enumerate(keys) if i in selected]

    by_ip = {x["ip"]: x for x in (payload.get("by_ip") or [])}
    for rule, ip in keys:
        items = groups[(rule, ip)]
        first = items[0]
        rule_name = first.get("rule_name") or rule
        level = first.get("level") or "medium"
        info = by_ip.get(ip) or {}
        paths = list(dict.fromkeys([i.get("path") or "" for i in items]))[:5]

        out.append({
            "title": f"{rule_name}：来自 {ip} 的攻击痕迹（{len(items)} 次）",
            "vuln_type": "log_evidence",
            "severity": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}.get(level, "medium"),
            "description": (
                f"访问日志中检测到 {rule_name} 特征 {len(items)} 次，来源 IP {ip}，"
                f"该 IP 在日志中共 {info.get('total_req', '?')} 次请求。"
            ),
            "detail": "命中路径：" + "；".join(p for p in paths if p),
            "solution": "确认这些请求是否已被 WAF 拦截；若已到达应用，检查对应接口是否存在该漏洞并修复，同时对来源 IP 做封禁或限速。",
            "evidence": {"items": [{
                "type": "log",
                "curl": "",
                "response": "\n".join(i.get("raw", "") for i in items[:10]),
                "note": f"原始日志（前 {min(len(items), 10)} 条）",
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }]},
        })
    return out


# ── API 越权 ──
def convert_api_diff(payload: dict, selected: list[int] | None) -> list[dict]:
    verdict = payload.get("verdict")
    if verdict not in ("bola_suspect", "identical", "review"):
        return []  # 权限正常的不生成漏洞
    url = payload.get("url", "")
    results = payload.get("results") or []
    shared = payload.get("shared_ids") or {}

    if verdict == "bola_suspect":
        title = f"疑似对象级越权（BOLA）：{url}"
        sev = "high"
    elif verdict == "identical":
        title = f"接口未做对象级隔离：{url}"
        sev = "medium"
    else:
        title = f"授权行为待确认：{url}"
        sev = "medium"

    detail_lines = []
    for r in results:
        detail_lines.append(
            f"{r['label']} → {r['status']} / {r['length']}B / {r['body_hash']}"
        )
    if shared:
        detail_lines.append("跨身份共享 ID：" + "，".join(f"{k}({','.join(v)})" for k, v in list(shared.items())[:5]))

    return [{
        "title": title,
        "vuln_type": "api_authz",
        "severity": sev,
        "description": payload.get("explain", ""),
        "detail": "逐身份结果：\n" + "\n".join(detail_lines),
        "solution": "在服务端按当前登录主体校验资源归属（不要只靠前端隐藏）；对功能级接口做角色白名单。",
        "evidence": {"items": [{
            "type": "api_diff",
            "curl": f"{payload.get('method', 'GET')} {url}",
            "response": "\n\n".join(
                f"### {r['label']} ({r['status']})\n{(r.get('body') or '')[:600]}" for r in results
            ),
            "note": f"结论：{verdict}（{payload.get('confidence')}）",
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }]},
    }]


# ── 移动应用 ──
def convert_mobile_scan(payload: dict, selected: list[int] | None) -> list[dict]:
    out = []
    fn = payload.get("filename") or "package"

    for s in payload.get("secrets") or []:
        out.append({
            "title": f"客户端硬编码密钥：{s['type']}（{fn}）",
            "vuln_type": "hardcoded_secret",
            "severity": "critical" if s["level"] == "critical" else "high",
            "description": f"在 {fn} 中发现硬编码的 {s['type']}，可直接从包里提取。",
            "detail": f"命中内容：{s['match'][:80]}",
            "solution": "将密钥下线轮换，改为服务端下发短期凭证；客户端不得持有长期密钥。",
            "evidence": {"items": [{
                "type": "mobile",
                "curl": "",
                "response": s["match"],
                "note": f"{fn} 中的 {s['type']}",
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }]},
        })

    risky = payload.get("dangerous_permissions") or []
    if risky:
        out.append({
            "title": f"申请高危权限 {len(risky)} 项（{fn}）",
            "vuln_type": "excessive_permission",
            "severity": "low",
            "description": "应用申请了与业务必要性存疑的高危权限。",
            "detail": "、".join(p.replace("android.permission.", "") for p in risky),
            "solution": "按最小权限原则裁剪；无法裁剪的需在隐私政策中说明用途。",
            "evidence": {"items": [{
                "type": "mobile", "curl": "",
                "response": "\n".join(risky),
                "note": "AndroidManifest 声明的危险权限",
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }]},
        })

    for pp in payload.get("packers") or []:
        out.append({
            "title": f"应用使用 {pp}（影响测试与逆向）",
            "vuln_type": "info",
            "severity": "info",
            "description": "包体被加固，静态分析受限，需要脱壳后才能做完整代码审计。",
            "detail": f"识别到加固特征：{pp}",
            "solution": "此项不是漏洞，仅记录测试条件限制。",
            "evidence": {"items": []},
        })
    return out


# ── CI/CD ──
def convert_cicd(payload: dict, selected: list[int] | None) -> list[dict]:
    out = []
    items = payload.get("items") or []
    if selected is not None:
        items = [x for i, x in enumerate(items) if i in selected]
    for f in items:
        out.append({
            "title": f"CI/CD 供应链风险：{f['rule']}",
            "vuln_type": "supply_chain",
            "severity": f.get("level", "medium"),
            "description": f.get("detail", ""),
            "detail": f"文件：{f.get('file')}\n证据：{f.get('evidence', '')}",
            "solution": f.get("fix", ""),
            "evidence": {"items": [{
                "type": "cicd",
                "curl": "",
                "response": str(f.get("evidence", ""))[:1500],
                "note": f"{f['rule']} @ {f.get('file')}",
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }]},
        })
    return out


CONVERTERS: dict[str, Callable[[dict, list[int] | None], list[dict]]] = {
    "ai_scan": convert_ai_scan,
    "log_analysis": convert_log_analysis,
    "api_diff": convert_api_diff,
    "mobile_scan": convert_mobile_scan,
    "cicd": convert_cicd,
}


@router.post("/ingest")
async def ingest_scan(
    project_id: int, req: IngestRequest,
    _=Depends(require_project), db: AsyncSession = Depends(get_db),
):
    """把某个工具的扫描结果批量转成漏洞条目（带去重）。"""
    conv = CONVERTERS.get(req.source)
    if not conv:
        raise HTTPException(400, f"不支持的结果来源: {req.source}（可用: {', '.join(CONVERTERS)}）")

    try:
        drafts = conv(req.payload, req.selected)
    except Exception as e:
        raise HTTPException(400, f"结果转换失败: {e}")

    if not drafts:
        return {"created": 0, "skipped": 0, "items": [], "message": "没有可导入的条目"}

    # 现有去重 hash
    hashes = [_h(d["title"], d["vuln_type"]) for d in drafts]
    existing = set()
    if hashes:
        rows = await db.execute(
            select(Finding.dedup_hash).where(
                Finding.project_id == project_id, Finding.dedup_hash.in_(hashes)
            )
        )
        existing = {r[0] for r in rows.all() if r[0]}

    created, skipped, out = 0, 0, []
    for d, h in zip(drafts, hashes):
        if h in existing:
            skipped += 1
            continue
        f = Finding(
            project_id=project_id,
            title=d["title"][:500],
            vuln_type=d["vuln_type"],
            severity=d["severity"],
            description=(d.get("description") or "")[:4000],
            detail=(d.get("detail") or "")[:8000],
            solution=(d.get("solution") or "")[:4000],
            evidence=d.get("evidence") or {},
            dedup_hash=h,
            fix_status="unfixed",
        )
        db.add(f)
        created += 1
        out.append({"title": f.title, "severity": f.severity})

    await db.commit()
    return {
        "created": created,
        "skipped": skipped,
        "items": out,
        "message": f"导入 {created} 条，跳过重复 {skipped} 条",
    }


@router.get("/ingest/sources")
def ingest_sources():
    return {
        "sources": [
            {"id": "ai_scan", "name": "AI 暴露面", "granularity": "每个暴露服务一条（同端口合并）"},
            {"id": "log_analysis", "name": "日志分析", "granularity": "每条规则 × 每个来源 IP 一条"},
            {"id": "api_diff", "name": "API 越权", "granularity": "疑似越权结论一条（正常不导入）"},
            {"id": "mobile_scan", "name": "移动应用", "granularity": "每个密钥一条 + 权限汇总 + 加固记录"},
            {"id": "cicd", "name": "CI/CD", "granularity": "每条规则命中一条"},
        ],
        "dedup": "按 title + vuln_type 的 hash 去重，同一结果重复导入不会翻倍",
    }