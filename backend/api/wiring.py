"""Wiring API: connects all core modules (vuln matching, dedup, risk scoring,
ATT&CK mapping, OPSEC monitor, import/export, pipeline execution) to endpoints.

TODO(refactor): This file is 740+ lines and should be split into:
  - api/vuln_intel.py    (vuln matching, knowledge search, roadmap)
  - api/pipeline.py      (pipeline execution, import/export)
  - api/ai_endpoints.py  (LLM test, AI assistant, report writer)
  - api/notifications.py (notification test, webhook management)
"""

from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.core.rbac import require_project, verify_project_access
from backend.database_sync import SyncSession
from backend.core.error_handler import logger

router = APIRouter()


# ─── Vulnerability Matching ──────────────────────────────

@router.post("/projects/{project_id}/match-vulns")
async def match_project_vulns(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.core.vuln_matcher import match_asset_vulns
    from backend.models.asset import Asset
    from backend.models.finding import Finding

    result = await db.execute(
        select(Asset).where(Asset.project_id == project_id, Asset.is_alive == True, Asset.deleted_at == None)
    )
    assets = result.scalars().all()

    matches = []
    with SyncSession() as sync_db:
        for asset in assets:
            asset_matches = match_asset_vulns(sync_db, asset)
            for m in asset_matches:
                existing = sync_db.execute(
                    select(Finding).where(
                        Finding.project_id == project_id,
                        Finding.asset_id == asset.id,
                        Finding.vuln_knowledge_id == m.vuln.id,
                    )
                )
                if existing.scalar_one_or_none():
                    continue

                finding = Finding(
                    project_id=project_id,
                    asset_id=asset.id,
                    vuln_knowledge_id=m.vuln.id,
                    title=f"[被动匹配] {m.vuln.title}",
                    vuln_type=m.vuln.vuln_type,
                    severity=m.vuln.severity,
                    cvss_score=m.vuln.cvss_score,
                    description=f"{m.vuln.description}\n\n匹配依据: {m.reason}",
                    solution=m.vuln.solution,
                    found_by="vuln_matcher",
                    is_verified=False,
                    combined_risk_score=m.confidence * 10,
                )
                sync_db.add(finding)
                matches.append({
                    "asset": f"{asset.host}:{asset.port or ''}",
                    "vuln": m.vuln.title,
                    "confidence": round(m.confidence, 2),
                    "reason": m.reason,
                })
        sync_db.commit()

    return {"matched": len(matches), "results": matches}


# ─── Dedup ────────────────────────────────────────────────

@router.post("/projects/{project_id}/dedup")
async def dedup_project_findings(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.core.dedup import dedup_findings_async

    result = await dedup_findings_async(db, project_id)

    return result


# ─── Risk Scoring ─────────────────────────────────────────

@router.post("/projects/{project_id}/score-risks")
async def score_project_risks(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.models.finding import Finding
    from backend.models.asset import Asset
    from backend.core.risk_scorer import compute_risk_score, risk_label
    import ipaddress

    result = await db.execute(
        select(Finding).where(Finding.project_id == project_id, Finding.is_false_positive == False, Finding.deleted_at == None)
    )
    findings = result.scalars().all()
    updated = 0

    for f in findings:
        asset = await db.get(Asset, f.asset_id) if f.asset_id else None
        importance = asset.importance if asset else "normal"

        is_public = False
        if asset and asset.host:
            try:
                addr = ipaddress.ip_address(asset.host)
                is_public = not (addr.is_private or addr.is_loopback)
            except ValueError:
                is_public = False

        score = compute_risk_score(
            severity=f.severity or "medium",
            asset_importance=importance,
            is_public=is_public,
        )
        f.combined_risk_score = score
        updated += 1

    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"updated": updated, "message": f"已为 {updated} 个漏洞计算综合风险评分"}


# ─── ATT&CK Mapping ──────────────────────────────────────

@router.get("/projects/{project_id}/attck-heatmap")
async def get_attck_heatmap(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.models.operational import AttackTimeline
    from backend.core.attck_mapping import generate_heatmap_data

    result = await db.execute(
        select(AttackTimeline).where(AttackTimeline.project_id == project_id)
    )
    entries = result.scalars().all()
    techniques = [e.attck_id for e in entries if e.attck_id]
    heatmap = generate_heatmap_data(techniques)
    return {"heatmap": heatmap, "total_techniques": len(set(techniques))}


@router.post("/projects/{project_id}/auto-attck")
async def auto_map_attck(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.models.operational import AttackTimeline
    from backend.core.attck_mapping import auto_detect_technique

    result = await db.execute(
        select(AttackTimeline).where(
            AttackTimeline.project_id == project_id,
            AttackTimeline.attck_id == None,
        )
    )
    entries = result.scalars().all()
    mapped = 0

    for entry in entries:
        tid, desc = auto_detect_technique(entry.action)
        if tid:
            entry.attck_id = tid
            mapped += 1

    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"total_unmapped": len(entries), "auto_mapped": mapped}


# ─── OPSEC Monitor ────────────────────────────────────────

class OpsecCheckRequest(BaseModel):
    engine_name: str = "nuclei"
    concurrency: int = 50
    target_count: int = 1


@router.post("/projects/{project_id}/opsec-check")
async def check_opsec(project_id: int, req: OpsecCheckRequest, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.models.project import Project
    from backend.core.opsec_monitor import check_scan_opsec

    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(404, "项目不存在")

    now = datetime.now(tz=None)  # Server local time for OPSEC window check
    is_work_hours = 9 <= now.hour <= 18 and now.weekday() < 5

    warnings = check_scan_opsec(
        engine_name=req.engine_name,
        concurrency=req.concurrency,
        target_count=req.target_count,
        is_work_hours=is_work_hours,
        project_mode=project.mode,
    )

    return {"warnings": [
        {"level": w.level, "category": w.category, "message": w.message, "suggestion": w.suggestion}
        for w in warnings
    ]}


# ─── Import / Export ──────────────────────────────────────

@router.post("/projects/{project_id}/import/csv-assets")
async def import_csv_assets(project_id: int, _=Depends(require_project), file: UploadFile = File(...), db: AsyncSession = Depends(get_db)):
    from backend.core.import_export import import_assets_from_csv
    from backend.database_sync import SyncSession as SS

    content = await file.read()
    try:
        csv_text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(400, "文件不是 UTF-8 编码，请另存为 UTF-8 后重试")

    try:
        with SS() as sync_db:
            count = import_assets_from_csv(sync_db, project_id, csv_text)
    except Exception as e:
        raise HTTPException(400, f"CSV 解析失败: {e}")

    # 0 条不是"成功导入 0 个"，几乎总是表头不对或列名没认出来。
    # 返回 200 会让用户以为导进去了。
    if count == 0:
        head = csv_text.splitlines()[0] if csv_text.strip() else "(空文件)"
        raise HTTPException(
            400,
            f"没有解析到任何资产。表头需要包含 host 或 ip 列，当前表头: {head[:120]}",
        )

    return {"imported": count, "message": f"成功导入 {count} 个资产"}


@router.post("/projects/{project_id}/import/nessus")
async def import_nessus_report(project_id: int, _=Depends(require_project), file: UploadFile = File(...), db: AsyncSession = Depends(get_db)):
    from backend.core.import_export import import_nessus_xml
    from backend.database_sync import SyncSession as SS

    content = await file.read()
    try:
        xml_text = content.decode("utf-8", "ignore")
    except Exception:
        raise HTTPException(400, "无法读取文件内容")

    try:
        with SS() as sync_db:
            count = import_nessus_xml(sync_db, project_id, xml_text)
    except Exception as e:
        raise HTTPException(400, f"Nessus 解析失败: {e}")

    if count == 0:
        raise HTTPException(
            400,
            "没有解析到任何漏洞：请确认是 Nessus 导出的 .nessus 文件，且包含 severity>=1 的 ReportItem",
        )

    return {"imported": count, "message": f"成功导入 {count} 个漏洞"}


@router.get("/projects/{project_id}/export/findings-csv")
async def export_findings_csv(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.core.import_export import export_findings_csv
    from backend.database_sync import SyncSession as SS
    import io

    with SS() as sync_db:
        csv_content = export_findings_csv(sync_db, project_id)

    return StreamingResponse(
        io.BytesIO(csv_content.encode("utf-8-sig")),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=findings_{project_id}.csv"},
    )


@router.get("/projects/{project_id}/export/archive")
async def export_project_archive(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.core.import_export import export_project_archive
    from backend.database_sync import SyncSession as SS

    with SS() as sync_db:
        archive = export_project_archive(sync_db, project_id)

    return archive


class ArchiveImportRequest(BaseModel):
    assets: list = []
    findings: list = []
    mode: str = "merge"   # merge 追加 / replace 先清空再导入


@router.post("/projects/{project_id}/import/archive")
async def import_project_archive_endpoint(
    project_id: int,
    req: ArchiveImportRequest,
    _=Depends(require_project),
    db: AsyncSession = Depends(get_db),
):
    """导入项目归档快照。此前只有导出，恢复不回来。"""
    from backend.core.import_export import import_project_archive
    from backend.database_sync import SyncSession as SS

    if not req.assets and not req.findings:
        raise HTTPException(400, "归档中没有任何资产或漏洞，请检查文件是否选错")

    if req.mode == "replace":
        from sqlalchemy import delete

        await db.execute(delete(Asset).where(Asset.project_id == project_id))
        await db.execute(delete(Finding).where(Finding.project_id == project_id))
        await db.commit()

    with SS() as sync_db:
        res = import_project_archive(sync_db, project_id, {
            "assets": req.assets, "findings": req.findings,
        })

    if res["assets"] == 0 and res["findings"] == 0:
        raise HTTPException(400, "归档解析后没有可导入的记录，请检查字段是否完整")

    return {
        **res,
        "message": f"导入 {res['assets']} 个资产、{res['findings']} 个漏洞"
                   + (f"，跳过 {res['skipped']} 条无效记录" if res["skipped"] else ""),
    }


# ─── Pipeline Execution ──────────────────────────────────

class PipelineRunRequest(BaseModel):
    pipeline_name: str = ""
    pipeline_dag: dict | None = None
    targets: list[str] = []


@router.get("/pipelines")
async def list_pipelines():
    import yaml
    from pathlib import Path
    from backend.config import get_settings

    settings = get_settings()
    pipeline_dir = Path("/app/pipelines")
    pipelines = []

    if pipeline_dir.exists():
        for f in pipeline_dir.glob("*.yaml"):
            try:
                with open(f) as fh:
                    data = yaml.safe_load(fh)
                pipelines.append({
                    "file": f.stem,
                    "name": data.get("name", f.stem),
                    "description": data.get("description", ""),
                    "node_count": len(data.get("nodes", [])),
                })
            except Exception as e:
                logger.warning(f"Failed to load pipeline {f.stem}: {e}")

    return {"items": pipelines}


@router.post("/projects/{project_id}/run-pipeline")
async def run_pipeline(project_id: int, req: PipelineRunRequest, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    import yaml
    from pathlib import Path
    from backend.core.boundary_checker import load_boundary_checker

    checker = await load_boundary_checker(db, project_id)
    violations = []
    for target in req.targets:
        check = checker.check_target(target)
        if not check.allowed:
            violations.append({"target": target, "reason": check.reason})
    if violations:
        raise HTTPException(400, detail={"message": "目标越界", "violations": violations})

    dag = req.pipeline_dag
    if not dag and req.pipeline_name:
        pipeline_file = Path(f"/app/pipelines/{req.pipeline_name}.yaml")
        if not pipeline_file.exists():
            raise HTTPException(404, f"流水线 {req.pipeline_name} 不存在")
        with open(pipeline_file) as f:
            data = yaml.safe_load(f)
        dag = {"nodes": data.get("nodes", []), "edges": data.get("edges", [])}

    if not dag:
        raise HTTPException(400, "未指定流水线配置")

    from backend.core.pipeline_executor import PipelineExecutor
    executor = PipelineExecutor()
    results = await executor.execute(dag, req.targets)
    return {"status": "completed", "results": results}


# ─── LLM Security Testing ────────────────────────────────

class LLMTestRequest(BaseModel):
    target_url: str
    api_key: str = ""
    headers: dict | None = None


@router.post("/projects/{project_id}/llm-security-test")
async def run_llm_security_test(project_id: int, req: LLMTestRequest, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.ai.llm_security_test import LLMSecurityTester
    from backend.core.ssrf_filter import validate_url_not_internal
    validate_url_not_internal(req.target_url)

    tester = LLMSecurityTester(
        target_url=req.target_url,
        api_key=req.api_key,
        headers=req.headers,
    )
    results = await tester.run_all_tests()

    passed = sum(1 for r in results if r.passed)
    failed = sum(1 for r in results if not r.passed)

    from backend.models.finding import Finding
    for r in results:
        if not r.passed:
            finding = Finding(
                project_id=project_id,
                title=f"[LLM安全] {r.test_name}",
                vuln_type="llm_security",
                severity=r.risk_level,
                description=f"分类: {r.category}\n{r.detail}",
                detail=f"攻击Prompt:\n{r.prompt}\n\nAI响应:\n{r.response}",
                solution="检查系统提示词防护,加强输入过滤和输出审核",
                found_by="llm_security_test",
            )
            db.add(finding)

    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据

    return {
        "total": len(results), "passed": passed, "failed": failed,
        "results": [
            {"test_name": r.test_name, "category": r.category, "passed": r.passed,
             "risk_level": r.risk_level, "detail": r.detail,
             "prompt": r.prompt[:200], "response": r.response[:200]}
            for r in results
        ],
    }


# ─── AI Report Writing ───────────────────────────────────

class VulnDescriptionRequest(BaseModel):
    title: str = ""
    vuln_type: str = ""
    severity: str = ""
    raw_detail: str = ""


@router.post("/projects/{project_id}/ai-vuln-description")
async def ai_generate_vuln_description(project_id: int, req: VulnDescriptionRequest, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.ai.report_writer import generate_vuln_description
    result = await generate_vuln_description(
        title=req.title,
        vuln_type=req.vuln_type,
        severity=req.severity,
        raw_detail=req.raw_detail,
    )
    return result


@router.post("/projects/{project_id}/ai-report-summary")
async def ai_generate_report_summary(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.ai.report_writer import generate_report_summary
    from backend.models.finding import Finding
    from sqlalchemy import func

    total = await db.scalar(select(func.count()).where(Finding.project_id == project_id, Finding.deleted_at == None))
    severities = {}
    for sev in ["critical", "high", "medium", "low"]:
        severities[sev] = await db.scalar(
            select(func.count()).where(Finding.project_id == project_id, Finding.severity == sev, Finding.deleted_at == None)
        )
    fixed = await db.scalar(
        select(func.count()).where(Finding.project_id == project_id, Finding.fix_status == "fixed", Finding.deleted_at == None)
    )

    summary = await generate_report_summary({
        "total": total, **severities,
        "fix_rate": round(fixed / total * 100, 1) if total > 0 else 0,
    })
    return {"summary": summary}


# ─── Notification Test ────────────────────────────────────

class NotifyTestRequest(BaseModel):
    webhook_url: str
    channel: str = "wecom"
    message: str = "RedScope 通知测试"


@router.post("/notify/test")
async def test_notification(req: NotifyTestRequest, request: Request):
    if not hasattr(request.state, 'role') or request.state.role != 'admin':
        raise HTTPException(403, "仅管理员可测试通知")
    from backend.core.notify import send_webhook
    from backend.core.ssrf_filter import validate_url_not_internal
    validate_url_not_internal(req.webhook_url)
    try:
        await send_webhook(req.channel, req.webhook_url, "RedScope 测试通知", req.message)
        return {"status": "sent"}
    except Exception as e:
        return {"status": "failed", "error": str(e)}


# ─── Proxy Routing ────────────────────────────────────────

@router.get("/projects/{project_id}/proxy-route")
async def get_proxy_route(project_id: int, target: str, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.core.proxy_router import ProxyRouter
    from backend.database_sync import SyncSession as SS

    with SS() as sync_db:
        router_inst = ProxyRouter(sync_db, project_id)
        route = router_inst.get_route(target)
        proxychains_conf = router_inst.generate_proxychains_config(target)

    if route:
        return {"proxy_url": route.proxy_url, "chain": route.chain, "proxychains_config": proxychains_conf}
    return {"proxy_url": None, "chain": [], "message": "该目标可直连,无需代理"}


# ─── AI Security Assistant ──────────────────────────────


class AIChatRequest(BaseModel):
    message: str
    project_id: int | None = None
    history: list[dict] | None = None


class AIScanRecommendRequest(BaseModel):
    asset_ids: list[int] = []


def get_llm_configured() -> bool:
    """AI 相关接口共用一个判断：没配 Key 就明确说没配，不要拿一段假回答糊过去。"""
    try:
        from backend.ai.llm_client import get_llm_client
        return bool(get_llm_client().api_key)
    except Exception:
        return False


@router.post("/ai/chat")
async def ai_chat(req: AIChatRequest, request: Request, db: AsyncSession = Depends(get_db)):
    from backend.ai.assistant import chat_with_assistant

    # Project access control: verify user has access to the requested project
    if req.project_id:
        await verify_project_access(request, req.project_id, db)

    msg_lower = req.message.lower()
    # 「检查配置」走规则，不需要大模型 —— 这是唯一在没配 Key 时也能给出实质结论的分支，
    # 所以标 fallback=true：界面把它当正常回答显示，不要当成「AI 没配」的提示。
    if any(kw in msg_lower for kw in ["检查配置", "帮我配置", "配置检查", "check config", "缺什么"]):
        return {
            "reply": await _check_system_config(db, req.project_id),
            "requires_config": not get_llm_configured(),
            "fallback": True,
        }

    context = ""
    if req.project_id:
        from backend.models.project import Project
        project = await db.get(Project, req.project_id)
        if project:
            from backend.models.finding import Finding
            from backend.models.asset import Asset
            finding_count = await db.scalar(select(func.count()).where(Finding.project_id == req.project_id, Finding.deleted_at == None))
            asset_count = await db.scalar(select(func.count()).where(Asset.project_id == req.project_id, Asset.deleted_at == None))
            context = f"项目: {project.name}, 模式: {project.mode}, 资产: {asset_count}, 漏洞: {finding_count}"

    configured = get_llm_configured()
    reply = await chat_with_assistant(req.message, context, history=req.history)
    return {"reply": reply, "requires_config": not configured}


async def _check_system_config(db, project_id=None):
    from backend.config import get_settings
    s = get_settings()
    issues = []
    ok = []

    if not s.llm_api_key:
        issues.append("❌ LLM API Key 未配置 → AI 助手/报告总结/攻击路径推导不可用。请在 设置→系统配置 中填入 API Key")
    else:
        ok.append("✅ LLM API 已配置")

    if not s.notify_webhook_url:
        issues.append("⚠️ 通知 Webhook 未配置 → 扫描完成和严重漏洞不会推送。请在 设置→通知设置 中配置")
    else:
        ok.append("✅ 通知 Webhook 已配置")

    if "dev" in s.secret_key.lower():
        issues.append("❌ 正在使用开发默认密钥！生产环境请设置 SECRET_KEY 环境变量")
    else:
        ok.append("✅ SECRET_KEY 已配置")

    if s.environment != "production":
        issues.append("⚠️ 当前环境: development（非生产模式）")

    try:
        import redis as redis_lib
        r = redis_lib.from_url(s.redis_url)
        r.ping()
        ok.append("✅ Redis 连接正常")
    except Exception:
        issues.append("❌ Redis 连接失败")

    if project_id:
        from backend.models.asset import Asset
        from backend.models.finding import Finding
        asset_count = await db.scalar(select(func.count()).where(Asset.project_id == project_id, Asset.deleted_at == None))
        finding_count = await db.scalar(select(func.count()).where(Finding.project_id == project_id, Finding.deleted_at == None))
        if asset_count == 0:
            issues.append(f"⚠️ 当前项目没有资产 → 请先添加资产或导入 CSV/Nessus")
        else:
            ok.append(f"✅ 当前项目有 {asset_count} 个资产")
        if finding_count > 0:
            ok.append(f"✅ 当前项目已发现 {finding_count} 个漏洞")

    from backend.core.plugin_manager import plugin_manager
    plugin_count = len(plugin_manager.list_plugins())
    if plugin_count == 0:
        issues.append("❌ 没有加载任何扫描工具 → 请在 工具管理 页面重新加载或添加工具")
    else:
        ok.append(f"✅ 已加载 {plugin_count} 个扫描工具")

    result = "📋 系统配置检查报告\n\n"
    if ok:
        result += "\n".join(ok) + "\n\n"
    if issues:
        result += "需要处理的问题:\n" + "\n".join(issues)
    else:
        result += "🎉 所有配置正常，可以开始使用！"

    return result


@router.post("/projects/{project_id}/ai/recommend-scan")
async def ai_recommend_scan(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.ai.assistant import recommend_scan_strategy
    from backend.models.asset import Asset

    result = await db.execute(
        select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None).limit(50)
    )
    assets = result.scalars().all()
    asset_info = [
        {"host": a.host, "port": a.port, "server": a.server, "application": a.application,
         "app_version": a.app_version, "os": a.os, "framework": a.framework}
        for a in assets
    ]
    if not get_llm_configured():
        return {
            "error": "AI 未配置：扫描推荐需要大模型。请在「系统设置 → 系统配置」填入 LLM API Key。",
            "requires_config": True,
            "recommendations": [],
        }
    recommendations = await recommend_scan_strategy(asset_info)
    return recommendations


@router.post("/projects/{project_id}/ai/attack-path")
async def ai_attack_path(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.ai.assistant import infer_attack_path
    from backend.models.finding import Finding
    from backend.models.asset import Asset
    from backend.models.operational import CompromisedHost

    # 之前这里直接引用了 findings / hosts 两个不存在的变量 —— 这个接口
    # 从上线起每次调用都是 NameError 500，界面上只看到「推导失败」。
    assets_result = await db.execute(
        select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None).limit(20)
    )
    assets = [{"host": a.host, "port": a.port, "server": a.server, "application": a.application}
              for a in assets_result.scalars().all()]

    findings_result = await db.execute(
        select(Finding).where(Finding.project_id == project_id, Finding.deleted_at == None)
        .order_by(Finding.severity, Finding.created_at.desc()).limit(30)
    )
    findings = []
    for f in findings_result.scalars().all():
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        findings.append({
            "title": f.title,
            "severity": f.severity,
            "vuln_type": f.vuln_type,
            "host": ev.get("host") or ev.get("url") or ev.get("target") or "",
        })

    hosts_result = await db.execute(
        select(CompromisedHost).where(CompromisedHost.project_id == project_id).limit(10)
    )
    hosts = [
        {"ip": h.ip, "hostname": h.hostname, "access_level": h.access_level}
        for h in hosts_result.scalars().all()
    ]

    if not get_llm_configured():
        return {
            "attack_path": "",
            "requires_config": True,
            "message": "AI 未配置：攻击路径推导需要大模型。请在「系统设置 → 系统配置」填入 LLM API Key。",
        }

    path = await infer_attack_path(findings, hosts, assets)
    return {"attack_path": path, "requires_config": False}


@router.post("/ai/query")
async def ai_natural_language_query(req: AIChatRequest, request: Request, db: AsyncSession = Depends(get_db)):
    from backend.ai.assistant import natural_language_query
    from backend.models.finding import Finding
    from backend.models.asset import Asset

    # Project access control: verify user has access to the requested project
    if req.project_id:
        await verify_project_access(request, req.project_id, db)
    else:
        # No project_id = cross-project query, only admins allowed
        role = getattr(request.state, "role", "viewer")
        if role != "admin":
            raise HTTPException(403, "跨项目查询仅管理员可用")

    if not get_llm_configured():
        return {
            "error": "AI 未配置：自然语言查询需要大模型。请在「系统设置 → 系统配置」填入 LLM API Key。",
            "requires_config": True,
            "results": [],
        }

    parsed = await natural_language_query(req.message)
    if "error" in parsed:
        return {"error": parsed["error"], "requires_config": False, "results": []}

    table = parsed.get("table", "findings")
    conditions = parsed.get("conditions", [])
    description = parsed.get("description", "")

    ALLOWED_FINDING_FIELDS = {"severity", "vuln_type", "fix_status", "is_verified", "found_by", "title"}
    ALLOWED_ASSET_FIELDS = {"host", "port", "application", "server", "importance", "is_alive", "scope_status"}
    ALLOWED_OPS = {"=", "!=", "like"}

    if table == "findings":
        query = select(Finding)
        if req.project_id:
            query = query.where(Finding.project_id == req.project_id)
        query = query.where(Finding.deleted_at == None)
        for cond in conditions:
            field = cond.get("field")
            op = cond.get("op", "=")
            value = cond.get("value")
            if field not in ALLOWED_FINDING_FIELDS or op not in ALLOWED_OPS:
                continue
            col = getattr(Finding, field)
            if op == "=":
                query = query.where(col == value)
            elif op == "!=":
                query = query.where(col != value)
            elif op == "like":
                query = query.where(col.ilike(f"%{str(value)[:100]}%"))
        query = query.limit(50)
        result = await db.execute(query)
        items = [{"id": f.id, "title": f.title, "severity": f.severity,
                  "vuln_type": f.vuln_type, "fix_status": f.fix_status}
                 for f in result.scalars().all()]
    else:
        query = select(Asset)
        if req.project_id:
            query = query.where(Asset.project_id == req.project_id)
        query = query.where(Asset.deleted_at == None)
        for cond in conditions:
            field = cond.get("field")
            op = cond.get("op", "=")
            value = cond.get("value")
            if field not in ALLOWED_ASSET_FIELDS or op not in ALLOWED_OPS:
                continue
            col = getattr(Asset, field)
            if op == "=":
                query = query.where(col == value)
            elif op == "like":
                query = query.where(col.ilike(f"%{str(value)[:100]}%"))
        query = query.limit(50)
        result = await db.execute(query)
        items = [{"id": a.id, "host": a.host, "port": a.port,
                  "application": a.application, "importance": a.importance}
                 for a in result.scalars().all()]

    return {"description": description, "table": table, "count": len(items), "results": items}


# ─── Auto Attack Chain Builder ───────────────────────────

@router.post("/projects/{project_id}/ai/build-attack-chain")
async def ai_build_attack_chain(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    """推导攻击链，返回可直接渲染的图数据。

    原实现整个交给 LLM，没配 API Key 就返回「AI 助手未配置」，还照样写一条
    AttackChain 记录。现在改成规则引擎：有数据就有图，没有数据就明说没有，
    不再产生「看起来跑过了」的空记录。
    """
    from backend.core.attack_chain import build_attack_chain, render_text
    from backend.models.finding import Finding, AttackChain
    from backend.models.asset import Asset
    from backend.models.operational import CompromisedHost, Credential

    # ── 资产（先查，findings 要用它补 target）
    assets_result = await db.execute(
        select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None).limit(50)
    )
    asset_rows = assets_result.scalars().all()
    assets = [
        {"host": a.host, "port": a.port, "server": a.server, "application": a.application}
        for a in asset_rows
    ]
    # Finding 表没有 target 列，攻击链需要「漏洞落在哪台机器」才能连到立足点。
    # 用 asset_id 反查 host:port 补上，否则「突破口 → 立足点」永远连不出来。
    asset_label = {}
    for a in asset_rows:
        asset_label[a.id] = f"{a.host}:{a.port}" if a.port else (a.host or "")

    # ── 漏洞
    findings_result = await db.execute(
        select(Finding).where(Finding.project_id == project_id, Finding.deleted_at == None)
        .order_by(Finding.severity).limit(50)
    )
    findings = [
        {"id": f.id, "title": f.title, "severity": f.severity,
         "vuln_type": f.vuln_type, "asset_id": f.asset_id,
         "description": f.description,
         "target": asset_label.get(f.asset_id) or ""}
        for f in findings_result.scalars().all()
    ]

    hosts_result = await db.execute(
        select(CompromisedHost).where(CompromisedHost.project_id == project_id)
    )
    hosts = [{"ip": h.ip, "hostname": h.hostname, "access_level": h.access_level,
              "shell_type": h.shell_type, "status": h.status}
             for h in hosts_result.scalars().all()]

    creds_result = await db.execute(
        select(Credential).where(Credential.project_id == project_id)
    )
    credentials = [
        {"id": c.id, "username": c.username, "reuse_count": c.reuse_count,
         "reuse_hosts": c.reuse_hosts}
        for c in creds_result.scalars().all()
    ]

    chain = build_attack_chain(findings, assets, hosts, credentials)

    # 没有可推导内容时不写记录：空记录会让人以为「跑过了」
    if not chain["nodes"]:
        return {
            "chain_id": None,
            "graph": chain,
            "attack_path": chain["summary"],
            "created": False,
        }

    text = render_text(chain)
    record = AttackChain(
        project_id=project_id,
        chain_name=f"攻击链推导 - {datetime.now().strftime('%m/%d %H:%M')}",
        description=text[:4000],
        combined_severity=chain["combined_severity"],
    )
    db.add(record)
    await db.flush()
    chain_id = record.id

    return {
        "chain_id": chain_id,
        "graph": chain,
        "attack_path": text,
        "created": True,
    }


@router.get("/projects/{project_id}/attack-chains")
async def list_attack_chains(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    """列出已保存的攻击链（此前只能建、不能查）。"""
    from backend.models.finding import AttackChain

    result = await db.execute(
        select(AttackChain).where(AttackChain.project_id == project_id)
        .order_by(AttackChain.created_at.desc()).limit(20)
    )
    return {"items": [
        {
            "id": c.id, "chain_name": c.chain_name,
            "combined_severity": c.combined_severity,
            "description": c.description,
            "created_at": c.created_at.isoformat() if c.created_at else None,
        }
        for c in result.scalars().all()
    ]}


# ─── AI Repair Roadmap ──────────────────────────────────

@router.post("/projects/{project_id}/ai/repair-roadmap")
async def ai_repair_roadmap(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.ai.llm_client import get_llm_client
    from backend.models.finding import Finding
    from backend.models.asset import Asset

    findings_result = await db.execute(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.deleted_at == None,
            Finding.fix_status.in_(["unfixed", "fixing"]),
        ).order_by(Finding.severity)
    )
    findings = findings_result.scalars().all()

    import json
    findings_data = [
        {"title": f.title, "severity": f.severity, "vuln_type": f.vuln_type,
         "cvss": float(f.cvss_score) if f.cvss_score else None,
         "risk_score": float(f.combined_risk_score) if f.combined_risk_score else None,
         "fix_status": f.fix_status}
        for f in findings
    ]

    client = get_llm_client()
    if not client.api_key:
        # 降级：没配 LLM 时按严重度和 CVSS 分档生成路线图。
        # 原来直接返回「AI 未配置」，等于这个功能在未配置的环境里完全不可用，
        # 但「先修什么、后修什么」本来就是可以用规则算出来的。
        def _bucket(f: dict) -> str:
            sev = (f.get("severity") or "").lower()
            cvss = f.get("cvss") or 0
            risk = f.get("risk_score") or 0
            if sev in ("critical", "high") or cvss >= 7.0 or risk >= 70:
                return "this_week"
            if sev == "medium" or cvss >= 4.0 or risk >= 40:
                return "this_month"
            return "next_quarter"

        buckets = {"this_week": [], "this_month": [], "next_quarter": []}
        for f in findings_data:
            buckets[_bucket(f)].append(f)

        label = {
            "this_week": "本周必修（严重/高危，或 CVSS ≥ 7.0）",
            "this_month": "本月重点（中危，或 CVSS ≥ 4.0）",
            "next_quarter": "下季度规划（低危与加固项）",
        }
        reason = {
            "this_week": "这类问题利用门槛低、影响直接，往往能一步拿到权限或数据，拖到下个迭代就是在赌没人来打。",
            "this_month": "单独利用影响有限，但常与其他问题组合放大，应在本次整改周期内处理。",
            "next_quarter": "属于纵深防御与加固范畴，可纳入常规迭代，但不宜长期搁置。",
        }

        parts = []
        for key in ("this_week", "this_month", "next_quarter"):
            items = buckets[key]
            if not items:
                continue
            parts.append(f"**{label[key]}**（{len(items)} 项）")
            parts.append(reason[key])
            for it in items[:10]:
                extra = []
                if it.get("cvss"):
                    extra.append(f"CVSS {it['cvss']}")
                if it.get("vuln_type"):
                    extra.append(it["vuln_type"])
                suffix = f"（{', '.join(extra)}）" if extra else ""
                parts.append(f"- {it['title']}{suffix}")
            if len(items) > 10:
                parts.append(f"- …另有 {len(items) - 10} 项同类问题")
            parts.append("")

        week = len(buckets["this_week"])
        total = len(findings)
        if total == 0:
            summary_line = "当前没有待修复项，建议按本次问题类型更新上线前检查清单。"
        elif week > 0:
            summary_line = (
                f"当前有 {total} 项待修复，其中 {week} 项需在本周内处理。"
                "建议先把本周必修项清零，再按月度节奏推进，避免一次性铺开导致修复质量下降。"
            )
        else:
            summary_line = (
                f"当前有 {total} 项待修复，均不属紧急级别。"
                "建议按月推进，同时把已修复项纳入复测，确认整改真的生效。"
            )

        parts.append("**给决策层的一句话**")
        parts.append(summary_line)

        return {
            "roadmap": "\n".join(parts),
            "findings_count": total,
            "source": "rule_engine",   # 标明不是 AI 生成的，避免误解
        }

    prompt = """你是安全顾问。根据以下未修复漏洞列表，生成一份「优先修复路线图」。

要求：
1. 按紧急程度分为：本周必修、本月重点、下季度规划
2. 每个分组说明理由（CVSS、武器化程度、资产重要性）
3. 给出具体修复建议和预估工时
4. 最后给一段给客户 CTO 看的总结（3句话）

漏洞数据："""

    roadmap = await client.chat(prompt, json.dumps(findings_data[:30], ensure_ascii=False))
    return {"roadmap": roadmap, "findings_count": len(findings)}
