from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from backend.config import get_settings
from backend.core.auth_middleware import auth_middleware
from backend.core.error_handler import global_exception_handler, request_logging_middleware, logger
from backend.core.rate_limiter import rate_limit_middleware
from backend.core.audit_logger import audit_log_middleware
from backend.database import get_db, init_db
from sqlalchemy import select, func, text
from sqlalchemy.ext.asyncio import AsyncSession
from backend.api import (
    auth, projects, scope, assets, scanning, findings, knowledge, plugins,
    reports, operational, terminal, manual_testing, baseline,
    wiring, sessions, tools, ai_scan, cicd_audit, log_analysis, api_logic, tls_probe, mobile_scan,
    scan_ingest, alert_triage, labs_api, report_templates,
)


async def _sync_plugins_to_db():
    """把 plugin_manager 里的插件写进 plugins 表（幂等）。

    只补不覆盖 is_enabled：管理员手动关掉的引擎不该在重启后被打开。
    """
    from sqlalchemy import select
    from backend.database import async_session
    from backend.models.scan_task import Plugin
    from backend.core.plugin_manager import plugin_manager

    try:
        async with async_session() as db:
            existing = (await db.execute(select(Plugin))).scalars().all()
            by_name = {p.name: p for p in existing}
            added = 0
            for pc in plugin_manager.list_plugins():
                row = by_name.get(pc.name)
                if row:
                    # 已存在：只更新展示信息，不动 is_enabled
                    row.display_name = pc.display_name or row.display_name
                    row.description = pc.description or row.description
                    row.category = pc.category or row.category
                    row.docker_image = pc.docker_image or row.docker_image
                    row.is_builtin = True
                else:
                    db.add(Plugin(
                        name=pc.name,
                        display_name=pc.display_name or pc.name,
                        description=pc.description or "",
                        category=pc.category or "",
                        run_mode="builtin" if pc.name in ("param-fuzz", "authz-check", "web-attacks") else "docker",
                        docker_image=pc.docker_image or "",
                        command_template=pc.command or "",
                        is_enabled=getattr(pc, "enabled", True),
                        is_builtin=True,
                        proxy_supported=bool(getattr(pc.proxy, "supported", False)),
                    ))
                    added += 1
            await db.commit()

            # 把库里的启用状态灌回内存。
            # DB 才是权威：管理员关掉某个引擎后重启服务，不该又被打开。
            from sqlalchemy import select as _sel
            rows = (await db.execute(_sel(Plugin))).scalars().all()
            for r in rows:
                plugin_manager.set_enabled(r.name, bool(r.is_enabled))

            if added:
                logger.info(f"[plugins] 同步 {added} 个插件到数据库")
    except Exception as e:
        logger.error(f"[plugins] 同步失败: {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("RedScope starting up...")
    await init_db()
    logger.info("Database initialized")

    # 补业务索引。测试库数据少感觉不到，客户几万条 findings 时
    # 没有索引就是全表扫描，列表页直接卡住。
    try:
        from backend.db_indexes import ensure_indexes
        from backend.database import engine
        await ensure_indexes(engine)
    except Exception as e:
        logger.warning(f"[index] 初始化索引失败（不影响启动）: {e}")
    from backend.core.plugin_manager import plugin_manager
    plugin_manager.load_all()
    logger.info(f"Loaded {len(plugin_manager.list_plugins())} plugins")

    # 把 YAML 里的插件同步进数据库（幂等 upsert）。
    # 不同步的话：列表读 YAML（14 个），开关写 plugins 表（0 条），
    # 点「启用/禁用」必然 404 —— 架构上两套数据源，谁都不知道对方存在。
    await _sync_plugins_to_db()
    yield
    logger.info("RedScope shutting down...")


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="渗透测试一体化工作台",
    lifespan=lifespan,
)

app.add_exception_handler(Exception, global_exception_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(BaseHTTPMiddleware, dispatch=audit_log_middleware)
app.add_middleware(BaseHTTPMiddleware, dispatch=auth_middleware)
app.add_middleware(BaseHTTPMiddleware, dispatch=rate_limit_middleware)
app.add_middleware(BaseHTTPMiddleware, dispatch=request_logging_middleware)

try:
    from prometheus_fastapi_instrumentator import Instrumentator
    Instrumentator().instrument(app).expose(app, endpoint="/metrics")
except ImportError:
    pass

app.include_router(auth.router, prefix="/api/v1/auth", tags=["认证"])
app.include_router(projects.router, prefix="/api/v1/projects", tags=["项目管理"])
app.include_router(scope.router, prefix="/api/v1/projects/{project_id}/scope", tags=["边界管理"])
app.include_router(assets.router, prefix="/api/v1/projects/{project_id}/assets", tags=["资产管理"])
app.include_router(scanning.router, prefix="/api/v1/projects/{project_id}/scans", tags=["扫描任务"])
app.include_router(findings.router, prefix="/api/v1/projects/{project_id}/findings", tags=["漏洞管理"])
# 工具结果 → 漏洞（闭环）：挂在 findings 前缀下，复用 require_project 的项目级鉴权
app.include_router(scan_ingest.router, prefix="/api/v1/projects/{project_id}/findings", tags=["结果入库"])
app.include_router(knowledge.router, prefix="/api/v1/knowledge", tags=["漏洞情报"])
app.include_router(plugins.router, prefix="/api/v1/plugins", tags=["插件管理"])
app.include_router(reports.router, prefix="/api/v1/projects/{project_id}/reports", tags=["报告生成"])
app.include_router(report_templates.router, prefix="/api/v1/report-templates", tags=["报告模板"])
app.include_router(operational.router, prefix="/api/v1/projects/{project_id}/ops", tags=["作战管理"])
app.include_router(terminal.router, prefix="/ws", tags=["终端"])
app.include_router(manual_testing.router, prefix="/api/v1/testing", tags=["手工测试"])
app.include_router(baseline.router, prefix="/api/v1/baseline", tags=["基线合规"])
app.include_router(wiring.router, prefix="/api/v1", tags=["核心能力"])
app.include_router(sessions.router, prefix="/api/v1", tags=["工作Session"])
app.include_router(tools.router, prefix="/api/v1/tools", tags=["工具集"])
app.include_router(ai_scan.router, prefix="/api/v1/tools", tags=["AI 暴露面"])
app.include_router(cicd_audit.router, prefix="/api/v1/tools", tags=["供应链检测"])
app.include_router(log_analysis.router, prefix="/api/v1/tools", tags=["日志分析"])
app.include_router(api_logic.router, prefix="/api/v1/tools", tags=["API 业务逻辑"])
app.include_router(tls_probe.router, prefix="/api/v1/tools", tags=["TLS 国密"])
app.include_router(mobile_scan.router, prefix="/api/v1/tools", tags=["移动应用"])
app.include_router(alert_triage.router, prefix="/api/v1/tools", tags=["告警分析"])
app.include_router(labs_api.router, prefix="/api/v1/labs", tags=["靶场自检"])


@app.get("/api/v1/health")
@app.get("/api/health")
async def health_check():
    from sqlalchemy import text
    from backend.database import async_session
    status = {"app": settings.app_name, "version": settings.app_version}
    try:
        async with async_session() as session:
            await session.execute(text("SELECT 1"))
        status["database"] = "ok"
    except Exception as e:
        logger.warning(f"Health check database failed: {e}")
        status["database"] = "error"

    try:
        from redis.asyncio import Redis as AsyncRedis
        r = AsyncRedis.from_url(settings.redis_url)
        await r.ping()
        await r.aclose()
        status["redis"] = "ok"
    except Exception as e:
        logger.warning(f"Health check redis failed: {e}")
        status["redis"] = "error"

    all_ok = status.get("database") == "ok" and status.get("redis") == "ok"
    status["status"] = "ok" if all_ok else "degraded"
    return status


@app.get("/api/v1/dashboard/summary")
async def dashboard_summary(request: Request, db: AsyncSession = Depends(get_db)):
    from backend.models.project import Project
    from backend.models.finding import Finding
    from backend.models.scan_task import ScanTask

    user_id = getattr(request.state, "user_id", 0)
    role = getattr(request.state, "role", "viewer")
    # 必须过滤软删：delete_project 只置 deleted_at，
    # 这里不过滤的话，删掉的项目照样算进「活跃项目 / 漏洞总数 / 修复率」，
    # 客户删完项目一看仪表盘数字没变，会以为删除没生效。
    proj_query = select(Project).where(Project.deleted_at == None).order_by(Project.updated_at.desc())
    if role != "admin":
        proj_query = proj_query.where(Project.created_by == user_id)

    proj_result = await db.execute(proj_query)
    projects = proj_result.scalars().all()
    project_ids = [p.id for p in projects]

    total_findings = 0
    crit_high = 0
    fixed = 0
    if project_ids:
        from sqlalchemy import case
        total_findings = await db.scalar(
            select(func.count()).where(Finding.project_id.in_(project_ids), Finding.deleted_at == None)
        ) or 0
        crit_high = await db.scalar(
            select(func.count()).where(
                Finding.project_id.in_(project_ids),
                Finding.deleted_at == None,
                Finding.severity.in_(["critical", "high"]),
            )
        ) or 0
        fixed = await db.scalar(
            select(func.count()).where(
                Finding.project_id.in_(project_ids),
                Finding.deleted_at == None,
                Finding.fix_status == "fixed",
            )
        ) or 0

    active_scans = []
    if project_ids:
        scan_result = await db.execute(
            select(ScanTask).where(
                ScanTask.project_id.in_(project_ids),
                ScanTask.status.in_(["running", "pending"]),
            )
        )
        active_scans = [
            {"id": s.id, "task_name": s.task_name, "scan_strategy": s.scan_strategy,
             "progress": s.progress, "project_id": s.project_id}
            for s in scan_result.scalars().all()
        ]

    from backend.models.asset import Asset
    # Batch query to avoid N+1: fetch all asset/finding counts in one query
    if project_ids:
        asset_counts_q = (
            select(Asset.project_id, func.count().label("cnt"))
            .where(Asset.project_id.in_(project_ids), Asset.deleted_at == None)
            .group_by(Asset.project_id)
        )
        finding_counts_q = (
            select(Finding.project_id, func.count().label("cnt"))
            .where(Finding.project_id.in_(project_ids), Finding.deleted_at == None)
            .group_by(Finding.project_id)
        )
        asset_counts = {pid: cnt for pid, cnt in (await db.execute(asset_counts_q)).all()}
        finding_counts = {pid: cnt for pid, cnt in (await db.execute(finding_counts_q)).all()}
    else:
        asset_counts = {}
        finding_counts = {}

    # 首页的「项目交付看板」要判断每个项目卡在哪个阶段，所以按项目给它
    # 待复测数、是否出过报告、最近活动时间。一次分组查询，不做 N+1。
    from backend.models.operational import Report

    status_rows = await db.execute(
        select(Finding.project_id, Finding.fix_status, func.count())
        .where(Finding.project_id.in_(project_ids), Finding.deleted_at == None)
        .group_by(Finding.project_id, Finding.fix_status)
    ) if project_ids else None
    status_map = {}
    if status_rows is not None:
        for pid, st, cnt in status_rows.all():
            status_map.setdefault(pid, {})[st or "unfixed"] = cnt

    reported_ids = set()
    if project_ids:
        reported_ids = set((await db.execute(
            select(Report.project_id).where(
                Report.project_id.in_(project_ids), Report.generated_at.isnot(None)
            )
        )).scalars().all())

    projects_data = []
    for p in projects[:10]:
        by_status = status_map.get(p.id, {})
        projects_data.append({
            "id": p.id, "name": p.name, "mode": p.mode, "status": p.status,
            "client_name": p.client_name,
            "asset_count": asset_counts.get(p.id, 0),
            "finding_count": finding_counts.get(p.id, 0),
            "retest_pending": by_status.get("retest_pending", 0) + by_status.get("reopen", 0),
            "checked": by_status.get("fixed", 0),
            "has_report": p.id in reported_ids,
            "auth_end_date": p.auth_end_date.isoformat() if p.auth_end_date else None,
            "last_activity": p.updated_at.isoformat() if p.updated_at else None,
        })

    recent_findings_data = []
    if project_ids:
        project_name_map = {p.id: p.name for p in projects}
        findings_result = await db.execute(
            select(Finding).where(
                Finding.project_id.in_(project_ids), Finding.deleted_at == None
            ).order_by(Finding.created_at.desc()).limit(10)
        )
        findings_list = findings_result.scalars().all()
        # Batch pre-fetch asset hosts to avoid N+1 queries
        asset_ids = list({f.asset_id for f in findings_list if f.asset_id})
        host_map = {}
        if asset_ids:
            hosts_result = await db.execute(
                select(Asset.id, Asset.host).where(Asset.id.in_(asset_ids))
            )
            host_map = {row.id: row.host for row in hosts_result.all()}
        for f in findings_list:
            host = host_map.get(f.asset_id) if f.asset_id else None
            # asset 没建时从 evidence 里兜底取，否则界面上「目标」列全是 '-'，
            # 客户看不出是哪台机器的漏洞 —— 报告里 URL 再全也没用，
            # 他一般是在界面上先扫一遍。
            if not host:
                ev = f.evidence if isinstance(f.evidence, dict) else {}
                host = ev.get("url") or ev.get("host") or ev.get("target") or ""
            recent_findings_data.append({
                "id": f.id, "title": f.title, "severity": f.severity,
                "host": host, "found_by": f.found_by, "project_id": f.project_id,
                "project_name": project_name_map.get(f.project_id, ""),
            })

    # 合规红线：这两件事会出事故，首页要能第一眼看见。
    #   · 实战项目没配授权范围 —— 扫描谁都不知道算不算越界
    #   · 近 30 天越界拦截 —— 已经拦下来的尝试，说明有人在往边界外打
    from backend.models.project import ScopeRule
    from backend.models.scan_task import BoundaryViolation

    projects_without_scope = 0
    if project_ids:
        combat_ids = [p.id for p in projects if p.mode == "combat"]
        if combat_ids:
            scoped_ids = set((await db.execute(
                select(ScopeRule.project_id).where(
                    ScopeRule.project_id.in_(combat_ids), ScopeRule.is_active == True
                )
            )).scalars().all())
            projects_without_scope = len([pid for pid in combat_ids if pid not in scoped_ids])

    violations_30d = 0
    if project_ids:
        violations_30d = await db.scalar(
            select(func.count()).where(
                BoundaryViolation.project_id.in_(project_ids),
                BoundaryViolation.created_at >= func.now() - text("interval '30 days'"),
            )
        ) or 0

    try:
        from backend.core.plugin_manager import plugin_manager
        _plugin_count = len(plugin_manager.list_plugins())
    except Exception:
        _plugin_count = 0

    return {
        "active_projects": len(projects),
        "projects_without_scope": projects_without_scope,
        "boundary_violations_30d": violations_30d,
        "total_findings": total_findings,
        "critical_high": crit_high,
        "fix_rate": round(fixed / total_findings * 100) if total_findings > 0 else 0,
        "active_scans": active_scans,
        "recent_projects": projects_data,
        "recent_findings": recent_findings_data,
        # 前端首页要显示「工具引擎 N 个」，之前没返回这个字段，
        # 页面上就是「工具引擎 None 个」。
        "plugin_count": _plugin_count,
    }


@app.get("/api/v1/global/scans")
async def global_scans(request: Request, db: AsyncSession = Depends(get_db)):
    from backend.models.project import Project
    from backend.models.scan_task import ScanTask

    user_id = getattr(request.state, "user_id", 0)
    role = getattr(request.state, "role", "viewer")
    # 软删的项目不该出现在全局列表里 —— 客户删掉的项目还挂在扫描页上，
    # 会以为删除没生效（仪表盘那边是同一个 bug）。
    proj_query = select(Project.id, Project.name).where(Project.deleted_at == None)
    if role != "admin":
        proj_query = proj_query.where(Project.created_by == user_id)
    proj_result = await db.execute(proj_query)
    project_map = {pid: name for pid, name in proj_result.all()}

    if not project_map:
        return {"items": []}

    scan_result = await db.execute(
        select(ScanTask)
        .where(ScanTask.project_id.in_(project_map.keys()))
        .order_by(ScanTask.created_at.desc())
        .limit(50)
    )
    tasks = scan_result.scalars().all()

    # 失败原因：全局列表里不给人看，用户只知道「失败了」不知道坏在哪，
    # 只能一个个项目点进去翻引擎日志。这里一次批量取回（不做 N+1）：
    #   stopped_reason 是任务级原因（人工停止、越界拦截）
    #   fail_reason 取第一个失败引擎的 error_message
    from backend.models.scan_task import EngineRun

    fail_map: dict[int, str] = {}
    failed_ids = [t.id for t in tasks if t.status in ("failed", "stopped")]
    if failed_ids:
        run_rows = await db.execute(
            select(EngineRun.scan_task_id, EngineRun.engine_name, EngineRun.error_message)
            .where(
                EngineRun.scan_task_id.in_(failed_ids),
                EngineRun.status == "failed",
                EngineRun.error_message.isnot(None),
            )
            .order_by(EngineRun.scan_task_id, EngineRun.id)
        )
        for task_id, engine_name, message in run_rows.all():
            text = (message or "").strip()
            if text and task_id not in fail_map:
                fail_map[task_id] = f"{engine_name}: {text}"[:300]

    return {"items": [
        {
            "id": t.id, "task_name": t.task_name, "scan_strategy": t.scan_strategy,
            "engines": t.engines, "status": t.status, "progress": t.progress,
            "total_targets": t.total_targets, "scanned_count": t.scanned_count,
            "vulns_found": t.vulns_found, "project_id": t.project_id,
            "project_name": project_map.get(t.project_id, ""),
            "stop_reason": t.stopped_reason,
            "fail_reason": fail_map.get(t.id) or (t.stopped_reason if t.status == "stopped" else None),
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "finished_at": t.finished_at.isoformat() if t.finished_at else None,
        }
        for t in tasks
    ]}


@app.get("/api/v1/global/findings")
async def global_findings(
    request: Request, severity: str = None, fix_status: str = None,
    db: AsyncSession = Depends(get_db),
):
    from backend.models.project import Project
    from backend.models.finding import Finding

    user_id = getattr(request.state, "user_id", 0)
    role = getattr(request.state, "role", "viewer")
    proj_query = select(Project.id, Project.name).where(Project.deleted_at == None)
    if role != "admin":
        proj_query = proj_query.where(Project.created_by == user_id)
    proj_result = await db.execute(proj_query)
    project_map = {pid: name for pid, name in proj_result.all()}

    if not project_map:
        return {"items": [], "stats": {}}

    query = select(Finding).where(Finding.project_id.in_(project_map.keys()), Finding.deleted_at == None)
    if severity:
        query = query.where(Finding.severity == severity)
    if fix_status:
        query = query.where(Finding.fix_status == fix_status)
    query = query.order_by(Finding.severity, Finding.created_at.desc()).limit(100)

    result = await db.execute(query)
    findings = result.scalars().all()

    total = await db.scalar(select(func.count()).where(Finding.project_id.in_(project_map.keys()), Finding.deleted_at == None)) or 0
    crit = await db.scalar(select(func.count()).where(Finding.project_id.in_(project_map.keys()), Finding.deleted_at == None, Finding.severity == "critical")) or 0
    high = await db.scalar(select(func.count()).where(Finding.project_id.in_(project_map.keys()), Finding.deleted_at == None, Finding.severity == "high")) or 0

    # 首页要的是「待办队列」，不是「总量」。状态分布和未验证线索一次分组拿到，
    # 别让前端拿 100 条样本去数 —— 样本会撒谎。
    scope_ids = list(project_map.keys())
    status_rows = await db.execute(
        select(Finding.fix_status, func.count())
        .where(Finding.project_id.in_(scope_ids), Finding.deleted_at == None)
        .group_by(Finding.fix_status)
    )
    by_status = {(k or "unfixed"): v for k, v in status_rows.all()}
    unverified = await db.scalar(
        select(func.count()).where(
            Finding.project_id.in_(scope_ids),
            Finding.deleted_at == None,
            Finding.is_verified == False,
        )
    ) or 0

    return {
        "items": [
            {"id": f.id, "title": f.title, "severity": f.severity, "vuln_type": f.vuln_type,
             "fix_status": f.fix_status, "found_by": f.found_by, "project_id": f.project_id,
             "project_name": project_map.get(f.project_id, ""),
             "created_at": f.created_at.isoformat() if f.created_at else None}
            for f in findings
        ],
        "stats": {
            "total": total,
            "critical": crit,
            "high": high,
            "by_status": by_status,
            "unverified": unverified,
        },
    }


@app.get("/api/v1/global/reports")
async def global_reports(request: Request, db: AsyncSession = Depends(get_db)):
    """跨项目的报告清单 + 「一个报告都还没出的项目」。

    首页的「待出报告」不能再让前端逐个项目去问（N+1），也不能用「有漏洞就算待出」糊过去。
    这里给两样东西：最近生成过哪些报告、哪些项目还没出过报告。
    """
    from backend.models.project import Project
    from backend.models.operational import Report

    user_id = getattr(request.state, "user_id", 0)
    role = getattr(request.state, "role", "viewer")
    proj_query = select(Project.id, Project.name).where(Project.deleted_at == None)
    if role != "admin":
        proj_query = proj_query.where(Project.created_by == user_id)
    project_map = {pid: name for pid, name in (await db.execute(proj_query)).all()}
    if not project_map:
        return {"items": [], "projects_without_report": 0, "total": 0}

    rows = await db.execute(
        select(Report)
        .where(Report.project_id.in_(project_map.keys()), Report.generated_at.isnot(None))
        .order_by(Report.generated_at.desc())
        .limit(20)
    )
    reports = rows.scalars().all()

    reported_ids = set((await db.execute(
        select(Report.project_id).where(
            Report.project_id.in_(project_map.keys()), Report.generated_at.isnot(None)
        )
    )).scalars().all())
    total = len(reported_ids)

    return {
        "items": [
            {
                "id": r.id,
                "title": r.title,
                "format": r.format,
                "project_id": r.project_id,
                "project_name": project_map.get(r.project_id, ""),
                "generated_at": r.generated_at.isoformat() if r.generated_at else None,
            }
            for r in reports
        ],
        "projects_without_report": len([pid for pid in project_map if pid not in reported_ids]),
        "total": total,
    }


@app.get("/api/v1/dashboard/trend")
async def dashboard_trend(days: int = 30, request: Request = None, db: AsyncSession = Depends(get_db)):
    """近 N 天「新发现」与「完成复测」的逐日计数。

    首页那条线要表达闭环，所以是两条：发现 vs 复测。
    时间序列必须后端聚合 —— 拿前端的 100 条样本按天分桶，天数一大就全是 0。
    """
    from backend.models.project import Project
    from backend.models.finding import Finding

    days = max(7, min(int(days or 30), 90))
    user_id = getattr(request.state, "user_id", 0)
    role = getattr(request.state, "role", "viewer")
    proj_query = select(Project.id).where(Project.deleted_at == None)
    if role != "admin":
        proj_query = proj_query.where(Project.created_by == user_id)
    project_ids = list((await db.execute(proj_query)).scalars().all())

    labels, new_series, retest_series = [], [], []
    today = datetime.now(timezone.utc).date()
    if not project_ids:
        for i in range(days - 1, -1, -1):
            d = today - timedelta(days=i)
            labels.append(d.strftime("%m/%d"))
            new_series.append(0)
            retest_series.append(0)
        return {"labels": labels, "new": new_series, "retested": retest_series}

    new_rows = await db.execute(
        select(func.date(Finding.created_at), func.count())
        .where(
            Finding.project_id.in_(project_ids),
            Finding.deleted_at == None,
            Finding.created_at >= func.now() - text(f"interval '{days} days'"),
        )
        .group_by(func.date(Finding.created_at))
    )
    new_map = {str(d): c for d, c in new_rows.all()}

    retest_rows = await db.execute(
        select(func.date(Finding.retested_at), func.count())
        .where(
            Finding.project_id.in_(project_ids),
            Finding.deleted_at == None,
            Finding.retested_at.isnot(None),
            Finding.retested_at >= func.now() - text(f"interval '{days} days'"),
        )
        .group_by(func.date(Finding.retested_at))
    )
    retest_map = {str(d): c for d, c in retest_rows.all()}

    for i in range(days - 1, -1, -1):
        d = today - timedelta(days=i)
        key = d.isoformat()
        labels.append(d.strftime("%m/%d"))
        new_series.append(int(new_map.get(key, 0)))
        retest_series.append(int(retest_map.get(key, 0)))

    return {"labels": labels, "new": new_series, "retested": retest_series}


@app.get("/api/v1/global/assets")
async def global_assets(request: Request, search: str = None, db: AsyncSession = Depends(get_db)):
    from backend.models.project import Project
    from backend.models.asset import Asset

    user_id = getattr(request.state, "user_id", 0)
    role = getattr(request.state, "role", "viewer")
    proj_query = select(Project.id, Project.name).where(Project.deleted_at == None)
    if role != "admin":
        proj_query = proj_query.where(Project.created_by == user_id)
    proj_result = await db.execute(proj_query)
    project_map = {pid: name for pid, name in proj_result.all()}

    if not project_map:
        return {"items": [], "total": 0}

    query = select(Asset).where(Asset.project_id.in_(project_map.keys()), Asset.deleted_at == None)
    if search:
        escaped_search = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(Asset.host.ilike(f"%{escaped_search}%"))
    query = query.order_by(Asset.first_seen_at.desc()).limit(100)

    result = await db.execute(query)
    assets = result.scalars().all()
    total = await db.scalar(select(func.count()).where(Asset.project_id.in_(project_map.keys()), Asset.deleted_at == None)) or 0

    return {
        "items": [
            {"id": a.id, "host": a.host, "port": a.port, "application": a.application,
             "server": a.server, "importance": a.importance, "is_alive": a.is_alive,
             "project_id": a.project_id, "project_name": project_map.get(a.project_id, "")}
            for a in assets
        ],
        "total": total,
    }


@app.get("/api/v1/search")
@app.get("/api/search")
async def global_search(q: str = "", request: Request = None, db: AsyncSession = Depends(get_db)):
    from backend.models.project import Project
    from backend.models.asset import Asset
    from backend.models.finding import Finding
    from backend.models.vuln_knowledge import VulnKnowledge

    if not q or len(q) < 2:
        return {"projects": [], "assets": [], "findings": [], "knowledge": []}

    # Escape SQL LIKE wildcards to prevent injection
    def _escape_like(s: str) -> str:
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    escaped_q = _escape_like(q)
    pattern = f"%{escaped_q}%"
    is_admin = getattr(request.state, 'role', '') == 'admin' if request else False
    user_id = getattr(request.state, 'user_id', 0) if request else 0

    # 全局搜索同样要排除已删项目，否则搜出来点进去是 404
    proj_query = select(Project).where(
        Project.deleted_at == None,
        Project.name.ilike(pattern) | Project.client_name.ilike(pattern),
    )
    if not is_admin:
        proj_query = proj_query.where(Project.created_by == user_id)
    proj_result = await db.execute(proj_query.limit(5))
    proj_rows = proj_result.scalars().all()
    project_ids = [p.id for p in proj_rows]
    projects_list = [{"id": p.id, "name": p.name, "type": "project"} for p in proj_rows]

    asset_query = select(Asset).where(
        (Asset.host.ilike(pattern) | Asset.application.ilike(pattern)),
        Asset.deleted_at == None,
    )
    if not is_admin and project_ids:
        asset_query = asset_query.where(Asset.project_id.in_(project_ids))
    elif not is_admin:
        asset_query = asset_query.where(Asset.project_id == -1)
    assets_result = await db.execute(asset_query.limit(5))

    finding_query = select(Finding).where(Finding.title.ilike(pattern), Finding.deleted_at == None)
    if not is_admin and project_ids:
        finding_query = finding_query.where(Finding.project_id.in_(project_ids))
    elif not is_admin:
        finding_query = finding_query.where(Finding.project_id == -1)
    findings_result = await db.execute(finding_query.limit(5))

    knowledge_result = await db.execute(
        select(VulnKnowledge).where(
            VulnKnowledge.title.ilike(pattern) | VulnKnowledge.cve_id.ilike(pattern)
        ).limit(5)
    )

    return {
        "projects": projects_list,
        "assets": [{"id": a.id, "host": a.host, "project_id": a.project_id, "type": "asset"} for a in assets_result.scalars()],
        "findings": [{"id": f.id, "title": f.title, "severity": f.severity, "project_id": f.project_id, "type": "finding"} for f in findings_result.scalars()],
        "knowledge": [{"id": k.id, "title": k.title, "cve_id": k.cve_id, "type": "knowledge"} for k in knowledge_result.scalars()],
    }