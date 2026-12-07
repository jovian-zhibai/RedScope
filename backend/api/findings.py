from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.core.rbac import require_project
from backend.models.finding import Finding
from backend.models.asset import Asset
import logging

logger = logging.getLogger(__name__)

router = APIRouter()


class FindingCreate(BaseModel):
    asset_id: int | None = None
    # 手动录入时通常只知道「打的是哪台机器」，不知道 asset_id。
    # 给了 target 就按 host 自动关联，否则攻击链无法把漏洞连到立足点。
    target: str | None = None
    title: str
    vuln_type: str | None = None
    severity: str = "medium"
    cvss_score: float | None = None
    description: str | None = None
    detail: str | None = None
    solution: str | None = None
    found_by: str = "manual"
    evidence: dict | None = None


@router.get("")
async def list_findings(
    project_id: int,
    severity: str | None = None,
    fix_status: str | None = None,
    page: int = 1,
    page_size: int = 50,
    _=Depends(require_project),
    db: AsyncSession = Depends(get_db),
):
    from backend.core.pagination import paginate
    # deleted_at 过滤已覆盖「被去重合并」的记录（_merge_group 会软删），
    # 这里再显式排除 fix_status='merged' 双保险 —— 历史数据里可能有
    # 只标了 merged 没软删的记录。
    query = select(Finding).where(
        Finding.project_id == project_id,
        Finding.deleted_at == None,
        Finding.fix_status != 'merged',
    ).order_by(Finding.created_at.desc())
    if severity:
        query = query.where(Finding.severity == severity)
    if fix_status:
        query = query.where(Finding.fix_status == fix_status)

    paged = await paginate(db, query, page, page_size)
    findings = paged["items"]

    # 批量取资产 host，避免逐条查（N+1）。
    # 前端表格「目标」列要显示是哪台机器的漏洞；只返回 asset_id 的话
    # 它得自己去查，实际上前端没查 —— 列里就一直是 '-'。
    _asset_ids = list({f.asset_id for f in findings if f.asset_id})
    _host_map: dict[int, str] = {}
    if _asset_ids:
        _rows = await db.execute(
            select(Asset.id, Asset.host, Asset.port).where(Asset.id.in_(_asset_ids))
        )
        for _id, _h, _p in _rows.all():
            _host_map[_id] = f"{_h}:{_p}" if _p else _h

    return {
        "total": paged["total"], "page": paged["page"],
        "page_size": paged["page_size"], "total_pages": paged["total_pages"],
        "items": [
        {
            "id": f.id, "title": f.title, "vuln_type": f.vuln_type,
            "severity": f.severity, "cvss_score": float(f.cvss_score) if f.cvss_score else None,
            "combined_risk_score": float(f.combined_risk_score) if f.combined_risk_score else None,
            "asset_id": f.asset_id,
            # 界面上「目标」列直接用这个；没有资产时从 evidence 兜底，
            # 否则老数据那批永远显示 '-'
            "host": _host_map.get(f.asset_id)
                    or (f.evidence or {}).get("url")
                    or (f.evidence or {}).get("host") or "",
            "fix_status": f.fix_status,
            "is_verified": f.is_verified, "is_false_positive": f.is_false_positive,
            "found_by": f.found_by,
            # 详情和置信度：前端列表要看置信度标签，详情抽屉要看问题说明和修复建议
            "confidence": f.confidence,
            "confidence_reason": f.confidence_reason,
            "description": f.description,
            "detail": f.detail,
            "solution": f.solution,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }
        for f in findings
    ]}


@router.post("")
async def create_finding(project_id: int, req: FindingCreate, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    asset_id = req.asset_id
    if not asset_id and req.target:
        # 从 "http://1.2.3.4:80/path" / "1.2.3.4:22" / "1.2.3.4" 里取 host
        raw = str(req.target).strip()
        if "://" in raw:
            raw = raw.split("://", 1)[1]
        host = raw.split("/", 1)[0].split(":", 1)[0].strip()
        if host:
            matched = await db.execute(
                select(Asset).where(
                    Asset.project_id == project_id,
                    Asset.host == host,
                    Asset.deleted_at == None,
                ).limit(1)
            )
            hit = matched.scalars().first()
            if hit:
                asset_id = hit.id

    finding = Finding(
        project_id=project_id,
        asset_id=asset_id,
        title=req.title,
        vuln_type=req.vuln_type,
        severity=req.severity,
        cvss_score=req.cvss_score,
        description=req.description,
        detail=req.detail,
        solution=req.solution,
        found_by=req.found_by,
        evidence=req.evidence,
    )
    db.add(finding)
    await db.flush()
    fid, ftitle = finding.id, finding.title
    await db.commit()
    return {"id": fid, "title": ftitle}


@router.get("/stats")
async def finding_stats(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    severities = {}
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = await db.scalar(
            select(func.count()).where(Finding.project_id == project_id, Finding.severity == sev, Finding.deleted_at == None)
        )
        severities[sev] = count

    total = sum(severities.values())

    # 修复率 = 真正 fixed 的条数 / 总数。
    # 这里原来写的是 fixed = total - unfixed ——「修复中 / 待复测 / 复发」全被算成已修复，
    # 界面上就出现「修复率 36.4%」而实际一条都没修完的情况（和首页口径也对不上）。
    rows = await db.execute(
        select(Finding.fix_status, func.count())
        .where(Finding.project_id == project_id, Finding.deleted_at == None)
        .group_by(Finding.fix_status)
    )
    by_status = {status or "unfixed": count for status, count in rows.all()}
    fixed = by_status.get("fixed", 0)
    unfixed = by_status.get("unfixed", 0)
    return {
        "total": total,
        "severities": severities,
        "unfixed": unfixed,
        "fixed": fixed,
        "by_status": by_status,
        "fix_rate": round(fixed / total * 100, 1) if total > 0 else 0,
    }


class FindingUpdate(BaseModel):
    title: str | None = None
    vuln_type: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    description: str | None = None
    detail: str | None = None
    solution: str | None = None
    fix_status: str | None = None
    is_verified: bool | None = None
    is_false_positive: bool | None = None
    evidence: dict | None = None
    attck_techniques: list | None = None


@router.put("/{finding_id}")
async def update_finding(project_id: int, finding_id: int, req: FindingUpdate, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")
    VALID_SEVERITY = {"critical", "high", "medium", "low", "info"}
    VALID_FIX_STATUS = {"unfixed", "fixing", "retest_pending", "fixed", "reopen", "accepted", "merged"}
    for field, value in req.model_dump(exclude_unset=True).items():
        if field == "severity" and value not in VALID_SEVERITY:
            raise HTTPException(400, f"无效的严重程度: {value}")
        if field == "fix_status" and value not in VALID_FIX_STATUS:
            raise HTTPException(400, f"无效的修复状态: {value}")
        setattr(finding, field, value)
    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"id": finding.id, "status": "updated"}


@router.get("/{finding_id}")
async def get_finding(project_id: int, finding_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")
    return {
        "id": finding.id, "title": finding.title, "vuln_type": finding.vuln_type,
        "severity": finding.severity, "cvss_score": float(finding.cvss_score) if finding.cvss_score else None,
        "description": finding.description, "detail": finding.detail, "solution": finding.solution,
        "asset_id": finding.asset_id, "found_by": finding.found_by,
        "is_verified": finding.is_verified, "is_false_positive": finding.is_false_positive,
        "fix_status": finding.fix_status, "evidence": finding.evidence,
        "retest_result": finding.retest_result,
        "retested_at": finding.retested_at.isoformat() if finding.retested_at else None,
        "fixed_at": finding.fixed_at.isoformat() if finding.fixed_at else None,
        "attck_techniques": finding.attck_techniques,
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
    }


@router.post("/{finding_id}/evidence")
async def append_evidence(
    project_id: int, finding_id: int,
    req: dict,
    _=Depends(require_project), db: AsyncSession = Depends(get_db),
):
    """给漏洞追加一条取证记录。

    存进 findings.evidence（JSONB），结构是 {"items": [...]}。
    每条记录建议包含：type / request / response / curl / note / ts。
    这里不做 HTTP 请求转发——复现由测试者在自己的终端执行，避免把平台变成 SSRF 跳板。
    """
    from datetime import datetime
    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")

    ev = finding.evidence or {}
    if not isinstance(ev, dict):
        ev = {}
    items = ev.get("items") or []
    if not isinstance(items, list):
        items = []

    record = {
        "type": req.get("type", "note"),
        "curl": req.get("curl", ""),
        "request": req.get("request"),
        "response": req.get("response"),
        "note": req.get("note", ""),
        "screenshot_id": req.get("screenshot_id"),
        "ts": datetime.now().isoformat(timespec="seconds"),
    }
    items.append(record)
    ev["items"] = items
    finding.evidence = ev
    # 标记 JSONB 变更（SQLAlchemy 对可变类型需要显式赋值）
    from sqlalchemy.orm.attributes import flag_modified
    flag_modified(finding, "evidence")
    await db.commit()
    return {"status": "ok", "count": len(items), "index": len(items) - 1}


@router.delete("/{finding_id}/evidence/{index}")
async def delete_evidence(
    project_id: int, finding_id: int, index: int,
    _=Depends(require_project), db: AsyncSession = Depends(get_db),
):
    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")
    ev = finding.evidence or {}
    items = (ev.get("items") or []) if isinstance(ev, dict) else []
    if index < 0 or index >= len(items):
        raise HTTPException(400, "索引越界")
    items.pop(index)
    ev["items"] = items
    finding.evidence = ev
    from sqlalchemy.orm.attributes import flag_modified
    flag_modified(finding, "evidence")
    await db.commit()
    return {"status": "ok", "count": len(items)}


RETEST_RESULTS = {"fixed", "still"}


class RetestRequest(BaseModel):
    result: str                       # fixed = 复测通过；still = 仍然存在
    note: str = ""
    curl: str = ""
    response: str = ""


@router.post("/{finding_id}/retest")
async def record_retest(
    project_id: int, finding_id: int, req: RetestRequest,
    _=Depends(require_project), db: AsyncSession = Depends(get_db),
):
    """记录一次整改复测，并把状态推到终态。

    复测是安服交付的收尾动作：客户说改完了，乙方必须自己再打一遍才算数。
    这里只记录结论和证据，不自动发起扫描——复测怎么打由测试人员决定，
    证据同样贴回来（平台不代发请求，避免变成 SSRF 跳板）。
    """
    from sqlalchemy.orm.attributes import flag_modified

    if req.result not in RETEST_RESULTS:
        raise HTTPException(400, f"无效的复测结论: {req.result}（只接受 fixed / still）")

    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")

    now = datetime.now(timezone.utc)
    finding.retest_result = req.result
    finding.retested_at = now
    if req.result == "fixed":
        finding.fix_status = "fixed"
        finding.fixed_at = now
    else:
        finding.fix_status = "reopen"

    # 复测记录进 evidence.items，报告里会自动带出来
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    items = ev.get("items") if isinstance(ev.get("items"), list) else []
    items.append({
        "type": "retest",
        "result": req.result,
        "curl": req.curl,
        "response": req.response,
        "note": req.note,
        "ts": now.isoformat(timespec="seconds"),
    })
    ev["items"] = items
    finding.evidence = ev
    flag_modified(finding, "evidence")
    await db.commit()

    return {
        "status": "ok",
        "fix_status": finding.fix_status,
        "retest_result": req.result,
        "retested_at": now.isoformat(timespec="seconds"),
        "evidence_count": len(items),
    }


@router.post("/retest/batch-mark")
async def batch_mark_retest(
    project_id: int, req: dict,
    _=Depends(require_project), db: AsyncSession = Depends(get_db),
):
    """把选中的漏洞批量标记为「待复测」。

    客户说"都修完了"的时候用：一次把几十条推进队列，
    然后逐条打、逐条写结论，报告里的复核表就是这批。
    """
    ids = req.get("finding_ids") or []
    if not isinstance(ids, list) or not ids:
        raise HTTPException(400, "finding_ids 不能为空")
    if len(ids) > 500:
        raise HTTPException(400, "一次最多 500 条")

    from sqlalchemy import update as sa_update
    result = await db.execute(
        sa_update(Finding)
        .where(Finding.project_id == project_id, Finding.id.in_(ids), Finding.deleted_at.is_(None))
        .values(fix_status="retest_pending")
    )
    await db.commit()
    return {"status": "ok", "marked": result.rowcount}


@router.get("/retest/queue")
async def retest_queue(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    """复测队列：待复测 + 复测未通过（要再盯）。"""
    rows = (await db.execute(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.deleted_at.is_(None),
            Finding.fix_status.in_(["retest_pending", "reopen"]),
        ).order_by(Finding.severity, Finding.id)
    )).scalars().all()
    return {
        "total": len(rows),
        "items": [
            {
                "id": f.id, "title": f.title, "severity": f.severity,
                "fix_status": f.fix_status, "retest_result": f.retest_result,
                "retested_at": f.retested_at.isoformat() if f.retested_at else None,
            }
            for f in rows
        ],
    }


@router.delete("/{finding_id}")
async def delete_finding(project_id: int, finding_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from datetime import datetime
    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")
    finding.deleted_at = datetime.now()
    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"status": "deleted"}


@router.post("/{finding_id}/rescan")
async def rescan_finding(project_id: int, finding_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    """Re-scan a specific finding to verify if it's been fixed."""
    finding = await db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(404, "漏洞不存在")

    host = ""
    detail = finding.detail or ""
    title = finding.title or ""
    import re
    matches = re.findall(r'([\w.\-]+:\d+)', f"{title} {detail}")
    if matches:
        host = matches[0]
    elif "Host:" in detail:
        host = detail.split("Host:")[-1].strip().split("\n")[0].strip()

    if not host:
        raise HTTPException(400, "无法从漏洞信息中提取目标地址")

    from backend.models.scan_task import ScanTask
    task = ScanTask(
        project_id=project_id,
        task_name=f"复测: {finding.title[:50]}",
        scan_strategy="standard",
        engines=["nuclei"],
        target_assets=[host],
        total_targets=1,
    )
    db.add(task)
    await db.flush()

    from backend.tasks.scan_worker import run_scan_task
    try:
        run_scan_task.delay(task.id)
    except Exception as e:
        logger.warning(f"Celery dispatch failed for retest ({e}), running in thread pool")
        import asyncio
        loop = asyncio.get_event_loop()
        loop.run_in_executor(None, run_scan_task.run, task.id)

    return {"scan_id": task.id, "target": host, "message": "复测任务已创建"}


@router.post("/link-assets")
async def link_findings_to_assets(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    """Backfill: associate unlinked findings with matching assets by host."""
    from backend.models.asset import Asset
    import socket, re

    unlinked = await db.execute(
        select(Finding).where(Finding.project_id == project_id, Finding.asset_id == None, Finding.deleted_at == None)
    )
    findings = unlinked.scalars().all()

    assets_result = await db.execute(select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None))
    assets = assets_result.scalars().all()

    asset_by_ip_port = {}
    for a in assets:
        asset_by_ip_port[(a.host, a.port)] = a

    dns_cache = {}

    linked = 0
    for f in findings:
        text = f"{f.title or ''} {f.detail or ''}"

        # Try to extract host:port from finding text
        matches = re.findall(r'([\w.\-]+):(\d+)', text)
        for host, port_str in matches:
            port = int(port_str)
            # Direct IP match
            if (host, port) in asset_by_ip_port:
                f.asset_id = asset_by_ip_port[(host, port)].id
                linked += 1
                break
            # DNS resolve and match
            if host not in dns_cache:
                try:
                    dns_cache[host] = socket.gethostbyname(host)
                except Exception:
                    dns_cache[host] = None
            resolved = dns_cache[host]
            if resolved and (resolved, port) in asset_by_ip_port:
                f.asset_id = asset_by_ip_port[(resolved, port)].id
                linked += 1
                break

    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"total_unlinked": len(findings), "linked": linked}
