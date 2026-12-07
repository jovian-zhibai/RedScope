"""Scan worker: executes scan tasks asynchronously via Celery."""

import asyncio
import json
from datetime import datetime
from pathlib import Path
from sqlalchemy import select
from sqlalchemy.orm import Session
from backend.tasks.celery_app import celery_app
from backend.config import get_settings
from backend.database_sync import SyncSession
from backend.core.plugin_manager import plugin_manager, PluginConfig
from backend.core.engine_orchestrator import EngineOrchestrator
from backend.core.boundary_checker import BoundaryChecker
from backend.models.project import Project, ScopeRule
from backend.models.scan_task import ScanTask, EngineRun
from backend.models.asset import Asset
from backend.models.finding import Finding

settings = get_settings()

plugin_manager.load_all()


# 扫描策略预设。
#
# 之前这四档里**一个内置引擎都没有** —— param-fuzz / web-attacks /
# authz-check / ssrf-check / tls-check 全不在列表里。
# 结果是：用户按「快速 / 标准 / 深度」跑，注入、XSS、文件包含、越权、
# SSRF 这些真漏洞一个都测不出来，只能手动去勾引擎。
# 这类缺口最伤：产品看起来「跑完了」，报告里却只有目录扫描和 CVE。
#
# 分档逻辑：
#   passive  —— 不碰目标业务，只做资产测绘（子域、指纹、证书）
#   quick    —— 端口 + 已知 CVE，10 分钟内能出结果
#   standard —— 加上参数级检测和 Web 攻击面（绝大多数渗透用这档）
#   deep     —— 全量，含越权、SSRF、TLS、目录爆破
STRATEGY_ENGINES = {
    "passive": ["subfinder", "httpx", "tls-check"],
    "quick": ["nmap", "nuclei"],
    "standard": ["nmap", "nuclei", "httpx", "param-fuzz", "web-attacks", "tls-check"],
    "deep": ["nmap", "nuclei", "httpx", "dirsearch",
             "param-fuzz", "web-attacks", "authz-check", "ssrf-check", "tls-check"],
}



def _unified_dedup_hash(f: dict) -> str:
    """统一的去重指纹：域名 + 漏洞类型 + 路径，**不含引擎名**。

    为什么不用解析器给的 dedup_hash：各解析器都把引擎名算进去了
    （_dedup_hash("nuclei", host, template)），导致同一漏洞被不同引擎
    报出时指纹不同 —— dedup_findings 按指纹分组，永远合不上。
    实测库里 fix_status='merged' 的记录数是 0，去重从来没生效过。

    只取域名和路径、不取完整 URL：同一个注入点带不同参数时应当合并，
    带不同路径时不应合并。
    """
    import hashlib
    from urllib.parse import urlparse

    raw_host = ""
    ev = f.get("evidence")
    if isinstance(ev, dict):
        raw_host = ev.get("url") or ev.get("host") or ev.get("target") or ""
    if not raw_host:
        raw_host = f.get("host") or ""
    title = f.get("title") or ""

    host_key, path_key = "", ""
    if raw_host:
        pu = urlparse(raw_host if "://" in raw_host else f"http://{raw_host}")
        host_key = (pu.hostname or "").lower()
        path_key = (pu.path or "").rstrip("/")
    else:
        # 没有 URL 时退化成用标题里的路径片段
        path_key = title[:60]

    vtype = (f.get("vuln_type") or "").lower().strip()
    raw = f"{host_key}|{vtype}|{path_key}"
    return hashlib.md5(raw.encode()).hexdigest()


def _engines_for_strategy(strategy: str) -> list[str]:
    return STRATEGY_ENGINES.get(strategy, STRATEGY_ENGINES["standard"])


WEB_ENGINES = {"nuclei", "httpx", "dirsearch", "ffuf", "sqlmap", "whatweb", "wafw00f", "afrog", "param-fuzz", "authz-check", "web-attacks", "ssrf-check", "tls-check"}
PORT_ENGINES = {"nmap", "fscan"}


def _build_params(target: str, engine_name: str) -> dict:
    params = {"target": target, "url": target, "domain": target}

    has_scheme = "://" in target
    host = target
    port = None

    if not has_scheme and ":" in target:
        h, _, p = target.rpartition(":")
        if p.isdigit():
            host = h
            port = p

    if engine_name in PORT_ENGINES:
        params["target"] = host
        params["domain"] = host
        if port:
            params["ports"] = port
    elif engine_name in WEB_ENGINES:
        # 只有「看起来是 Web 服务」的端口才补 http://。
        # Redis(6379/6380)、MySQL(3306) 这类裸 TCP 服务如果被补上 scheme，
        # 工具会把它当成一个「返回乱码的 HTTP 服务」，永远匹配不到任何模板
        # —— 靶场自检一直 0 检出就是这么来的。
        WEB_PORTS = {
            80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888,
            3000, 5000, 9000, 9200, 11434,
        }
        _port_num = int(port) if port and str(port).isdigit() else None
        _looks_web = _port_num is None or _port_num in WEB_PORTS
        if not has_scheme and _looks_web:
            url = f"http://{target}"
            params["target"] = url
            params["url"] = url
        params["domain"] = host

    return params


def _import_parser(parser_path: str):
    import importlib.util
    spec = importlib.util.spec_from_file_location("parser", parser_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_progress_cb(task_id: int, engine_idx: int, engine_count: int):
    """构造写库的进度回调，节流 3 秒。

    为什么要节流：param-fuzz 在爬取阶段每页都回调，几千次 UPDATE
    会把数据库打满，反而拖慢扫描。
    """
    import time as _time
    state = {"last": 0.0}

    def _cb(done, total):
        now = _time.monotonic()
        if now - state["last"] < 3:
            return
        state["last"] = now
        try:
            frac = (done / total) if total else 1.0
            frac = max(0.0, min(1.0, frac))
            pct = int((engine_idx + frac) / max(engine_count, 1) * 100)
            from backend.database_sync import SyncSession as _SS
            with _SS() as _db:
                _db.query(ScanTask).filter(ScanTask.id == task_id).update(
                    {"progress": max(1, min(99, pct))}
                )
                _db.commit()
        except Exception:
            pass

    return _cb


@celery_app.task(bind=True, name="run_scan_task")
def run_scan_task(self, scan_task_id: int):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(_run_scan_task_async(self, scan_task_id))
    finally:
        loop.close()


async def _run_scan_task_async(task_self, scan_task_id: int):
    with SyncSession() as db:
        task = db.get(ScanTask, scan_task_id)
        if not task:
            # 静默返回会让任务永远停在 pending，日志里什么都看不到。
            import logging as _logging
            _logging.getLogger("scan_worker").error(
                f"scan_task_id={scan_task_id} 在库里不存在（多半是投递时事务未提交）"
            )
            return {"error": "Task not found", "scan_task_id": scan_task_id}

        task.status = "running"
        task.started_at = datetime.now()
        db.commit()

        project = db.get(Project, task.project_id)
        rules = db.execute(
            select(ScopeRule).where(ScopeRule.project_id == task.project_id)
        ).scalars().all()
        checker = BoundaryChecker(project, rules)

        engines = task.engines or _engines_for_strategy(task.scan_strategy)
        targets = task.target_assets or []

        # 出站限速按项目配置生效。
        # 四档：passive 2/s、standard 10/s、aggressive 30/s、unlimited 不限。
        # 靶场、演示、客户明确同意全速的场景用 unlimited ——
        # 限速是保护客户生产系统的，压不坏的靶场没必要跟着慢。
        try:
            from backend.core.scan_throttle import scan_throttle
            INTENSITY_RATE = {"passive": 2, "standard": 10, "aggressive": 30}
            _intensity = (project.scan_intensity or "standard").lower()
            if _intensity == "unlimited":
                scan_throttle.configure(enabled=False)
                _desc = "不限"
            else:
                _rate = INTENSITY_RATE.get(_intensity, 10)
                _cap = project.max_concurrency or _rate
                _rate = max(1, min(_rate, _cap))
                scan_throttle.configure(rate=_rate, burst=max(1, _rate), enabled=True)
                _desc = f"{_rate} req/s"
            import logging as _lg
            _lg.getLogger("scan_worker").info(
                f"[throttle] 项目 {project.id} 强度={_intensity} "
                f"上限={project.max_concurrency} → {_desc}"
            )
        except Exception:
            pass

        total_vulns = 0
        skipped_targets = []
        total_steps = len(engines) * len(targets)
        completed_steps = 0

        for engine_idx, engine_name in enumerate(engines):
            plugin = plugin_manager.get_plugin(engine_name)
            # 禁用的引擎直接跳过，并在任务里记一条说明。
            # 客户在「工具引擎」页面关掉某个引擎，意思就是不要再跑它 ——
            # 静默照跑是最不尊重人的做法，尤其是 nmap 这种又慢又有响声的。
            if plugin and not getattr(plugin, "enabled", True):
                import logging as _lg2
                _lg2.getLogger("scan_worker").info(
                    f"[{engine_name}] 已被禁用，跳过"
                )
                completed_steps += 1
                task.progress = int(completed_steps / total_steps * 100) if total_steps > 0 else 100
                db.commit()
                continue
            if not plugin:
                engine_run = EngineRun(
                    scan_task_id=task.id, engine_name=engine_name, status="failed",
                    started_at=datetime.now(), finished_at=datetime.now(),
                    error_message=f"插件 '{engine_name}' 未找到，请检查插件是否已加载",
                )
                db.add(engine_run)
                db.commit()
                continue

            engine_run = EngineRun(
                scan_task_id=task.id,
                engine_name=engine_name,
                status="running",
                started_at=datetime.now(),
            )
            db.add(engine_run)
            db.commit()

            engine_vulns = 0
            result = None          # targets 为空时循环不执行，避免未绑定
            engine_failed = False  # 多 target 时任一失败即算该引擎失败
            try:
                from backend.core.engine_orchestrator import orchestrator
                from backend.core.proxy_router import ProxyRouter
                proxy_router = ProxyRouter(db, task.project_id)

                for i, target in enumerate(targets):
                    check = checker.check_target(target)
                    if not check.allowed:
                        skipped_targets.append(f"{target}: {check.reason}")
                        task.scanned_count = i + 1
                        completed_steps += 1
                        task.progress = int(completed_steps / total_steps * 100) if total_steps > 0 else 100
                        db.commit()
                        continue

                    proxy_url = None
                    route = proxy_router.get_route(target)
                    if route:
                        proxy_url = route.proxy_url

                    params = _build_params(target, engine_name)
                    # 认证信息整包透传：内置引擎直接读，容器引擎目前忽略。
                    if getattr(task, "auth_config", None):
                        params["auth_config"] = task.auth_config
                    # 进度回调：内置引擎每爬一页/每测一个端点就上报一次（节流 3 秒）。
                    # 不回调的话 param-fuzz 跑十几分钟界面纹丝不动。
                    _cb = _make_progress_cb(task.id, engine_idx, len(engines))
                    result = await orchestrator.run_engine(
                        plugin, params, proxy_url=proxy_url,
                        task_id=f"{task.id}_{engine_name}_{i}", progress_cb=_cb,
                    )

                    import logging
                    logging.getLogger("scan_worker").info(f"[{engine_name}] target={target} success={result.success} output_path={result.output_path} error={result.error[:200] if result.error else ''}")

                    if result.job_id:
                        engine_run.runner_job_id = result.job_id
                        db.commit()

                    if result.success and result.output_path:
                        findings = _parse_results(db, plugin, result.output_path, task.project_id)
                        engine_vulns += len(findings)
                        total_vulns += len(findings)

                        # Instant notification for critical findings
                        critical_findings = [f for f in findings if f.severity == "critical"]
                        if critical_findings:
                            await _notify_critical_instant(critical_findings, task.task_name or f"扫描#{task.id}")

                    if not result.success:
                        engine_failed = True
                        engine_run.error_message = (engine_run.error_message or "") + (result.error or "")[:1000]

                    task.scanned_count = i + 1
                    completed_steps += 1
                    task.progress = int(completed_steps / total_steps * 100) if total_steps > 0 else 100
                    db.commit()
                    task_self.update_state(state="PROGRESS", meta={"progress": task.progress})

                # 之前这里无条件写 completed：runner 不可达、镜像不存在等
                # 失败路径只记了 error_message，状态还是成功 —— 任务看着跑完了，
                # 实际一个资产都没产出。必须按实际结果决定。
                engine_run.status = "failed" if engine_failed else "completed"
                engine_run.vulns_found = engine_vulns
                engine_run.finished_at = datetime.now()
                # Always store stderr summary for debugging
                if result.error and not engine_run.error_message:
                    engine_run.error_message = result.error[:1000]
                if skipped_targets:
                    engine_run.error_message = (engine_run.error_message or "") + f"\n跳过 {len(skipped_targets)} 个目标: " + "; ".join(skipped_targets[:5])

            except Exception as e:
                engine_run.status = "failed"
                engine_run.error_message = str(e)[:2000]
                engine_run.finished_at = datetime.now()

            db.commit()

        failed_run = db.execute(
            select(EngineRun).where(EngineRun.scan_task_id == task.id, EngineRun.status == "failed")
        ).scalars().first()
        task.status = "failed" if failed_run and total_vulns == 0 else "completed"
        task.vulns_found = total_vulns
        task.finished_at = datetime.now()
        db.commit()

        # Post-scan: dedup + risk scoring
        try:
            from backend.core.dedup import dedup_findings
            dedup_findings(db, task.project_id)
        except Exception as e:
            import logging
            logging.getLogger("scan_worker").error(f"Dedup failed for project {task.project_id}: {e}")

        try:
            from backend.core.risk_scorer import compute_risk_score
            from backend.models.asset import Asset as AssetModel
            findings_to_score = db.execute(
                select(Finding).where(Finding.project_id == task.project_id, Finding.combined_risk_score == None, Finding.deleted_at == None)
            ).scalars().all()
            for f in findings_to_score:
                asset = db.get(AssetModel, f.asset_id) if f.asset_id else None
                f.combined_risk_score = compute_risk_score(
                    severity=f.severity or "medium",
                    asset_importance=asset.importance if asset else "normal",
                )
            db.commit()
        except Exception as e:
            import logging
            logging.getLogger("scan_worker").error(f"Risk scoring failed for project {task.project_id}: {e}")

        # Post-scan: send notification
        try:
            from backend.config import get_settings as _get_settings
            _settings = _get_settings()
            if _settings.notify_webhook_url:
                from backend.core.notify import notify_scan_complete
                await notify_scan_complete(
                    _settings.notify_webhook_url, _settings.notify_channel,
                    task.task_name or f"扫描任务#{task.id}", total_vulns,
                )
        except Exception as e:
            import logging
            logging.getLogger("scan_worker").error(f"Notification failed for task {task.id}: {e}")

    return {"task_id": scan_task_id, "vulns_found": total_vulns}


async def _notify_critical_instant(findings, task_name: str):
    try:
        _settings = get_settings()
        if not _settings.notify_webhook_url:
            return
        titles = ", ".join(f.title[:50] for f in findings[:3])
        message = f"🚨 紧急: 扫描「{task_name}」发现 {len(findings)} 个严重漏洞!\n{titles}"
        from backend.core.notify import send_webhook
        await send_webhook(_settings.notify_channel, _settings.notify_webhook_url, "RedScope 严重漏洞告警", message)
    except Exception as e:
        import logging
        logging.getLogger("scan_worker").warning(f"Failed to send critical instant notification: {e}")


def _parse_results(db: Session, plugin: PluginConfig, output_dir: str, project_id: int) -> list:
    from backend.parsers.builtin import parse_output
    parsed_data = parse_output(plugin.name, plugin.output_format, output_dir, plugin.output_path)
    created_findings = []
    for f in parsed_data:
        if f.get("type") == "asset":
            existing = db.execute(
                select(Asset).where(
                    Asset.project_id == project_id,
                    Asset.host == f.get("host", ""),
                    Asset.port == f.get("port"),
                )
            ).scalar_one_or_none()
            if existing:
                if f.get("product"):
                    existing.application = f["product"]
                if f.get("version"):
                    existing.app_version = f["version"]
                if f.get("service"):
                    existing.server = f["service"]
                if f.get("server"):
                    existing.server = f["server"]
                if f.get("url"):
                    existing.url = f["url"]
                if f.get("tech_stack"):
                    existing.fingerprint_raw = f["tech_stack"]
                existing.last_seen_at = datetime.now()
                existing.discovered_by = plugin.name
            else:
                asset = Asset(
                    project_id=project_id,
                    asset_type=f.get("asset_type", "ip"),
                    host=f.get("host", ""),
                    port=f.get("port"),
                    protocol=f.get("protocol"),
                    url=f.get("url"),
                    server=f.get("service") or f.get("server"),
                    application=f.get("product"),
                    app_version=f.get("version"),
                    fingerprint_raw=f.get("tech_stack"),
                    discovered_by=plugin.name,
                    is_alive=True,
                )
                db.add(asset)
        else:
            asset_id = None
            host = f.get("host", "")
            if host:
                from urllib.parse import urlparse
                parsed = urlparse(host) if "://" in host else urlparse(f"http://{host}")
                lookup_host = parsed.hostname or host
                lookup_port = parsed.port
                asset_query = select(Asset).where(Asset.project_id == project_id, Asset.host == lookup_host)
                if lookup_port:
                    asset_query = asset_query.where(Asset.port == lookup_port)
                matched_asset = db.execute(asset_query).scalars().first()
                if matched_asset:
                    asset_id = matched_asset.id
                elif lookup_host:
                    # 匹配不到就**建一条**，不能就这么放过。
                    # 只跑 nuclei / param-fuzz 这类不出资产的引擎时（nmap/httpx
                    # 没选），项目里一条 asset 都没有 —— 于是每个 finding 的
                    # asset_id 都是 None，界面上「目标」列全是 '-'，
                    # 客户看不出这个漏洞是哪台机器的。报告里 URL 再全也没用，
                    # 他一般先在界面上扫一遍。
                    _new_asset = Asset(
                        project_id=project_id,
                        host=lookup_host,
                        port=lookup_port,
                        asset_type="url" if "://" in str(host) else "ip",
                        url=str(host)[:500],
                        is_alive=True,
                    )
                    db.add(_new_asset)
                    db.flush()          # 拿 id 才能挂到 finding 上
                    asset_id = _new_asset.id

            # 补齐漏洞详情：解析器只产出标题和简述，客户看不懂「这意味着什么」。
            # detail/solution 为空时按 vuln_type 从内置知识库补，
            # 解析器自己给了内容就不覆盖（它可能有更具体的证据）。
            detail = f.get("detail")
            solution = f.get("solution")
            if not detail or not solution:
                from backend.core.vuln_details import enrich
                extra = enrich(f.get("vuln_type"), f.get("title", ""))
                detail = detail or extra.get("detail")
                solution = solution or extra.get("solution")

            # 置信度：同一次扫描里，别的引擎有没有报同一个问题。
            # 两个引擎都报了 → 误报概率大降 → high。
            # 注意跨引擎统计只能查库：单个引擎的解析结果里看不到别的引擎
            # 报了什么，而且后跑的引擎能看到先跑的，形成交叉验证。
            #
            # 但引擎自己给出的 high 不要覆盖：param-fuzz 这类引擎的判定
            # 基于实证（读到 /etc/passwd 内容、SQL 报错原文、payload 原样反射），
            # 比通用规则更硬。覆盖它等于把最可靠的证据降级。
            from backend.core.confidence import assess
            from sqlalchemy import func as _func
            _given = f.get("confidence")
            _given_reason = f.get("confidence_reason") or ""
            if _given == "high" and _given_reason:
                conf, conf_reason = "high", _given_reason
            else:
                _others = db.execute(
                    select(_func.count(Finding.id.distinct())).where(
                        Finding.project_id == project_id,
                        Finding.title == f.get("title"),
                        Finding.found_by != plugin.name,
                        Finding.deleted_at.is_(None),
                    )
                ).scalar() or 0
                conf, conf_reason = assess(f, cross_engine_hits=1 + _others)
                if _given_reason and conf == "medium" and _given == "medium":
                    conf_reason = _given_reason

            finding = Finding(
                project_id=project_id,
                asset_id=asset_id,
                title=f.get("title", "Unknown"),
                vuln_type=f.get("vuln_type"),
                severity=f.get("severity", "info"),
                cvss_score=f.get("cvss_score"),
                description=f.get("description"),
                detail=detail,
                solution=solution,
                found_by=plugin.name,
                evidence=f.get("evidence"),
                dedup_hash=_unified_dedup_hash(f),
                confidence=conf,
                confidence_reason=conf_reason,
            )
            db.add(finding)
            created_findings.append(finding)
    db.commit()
    return created_findings


@celery_app.task(name="intel_sync")
def sync_vulnerability_intel(source: str | None = None):
    """同步漏洞情报。

    之前无论传什么都会同时跑 NVD 和 CNVD —— 界面上两个按钮点哪个结果都一样，
    用户根本分不清刚才同步的是哪个源。现在按 source 只跑一个；
    不传则两个都跑（留给定时任务）。
    """
    source = (source or "").lower()
    if source in ("", "nvd"):
        from backend.intel.nvd_fetcher import fetch_latest as fetch_nvd
        fetch_nvd()
    if source in ("", "cnvd"):
        from backend.intel.cnvd_fetcher import fetch_latest as fetch_cnvd
        fetch_cnvd()


@celery_app.task(name="asset_monitor")
def monitor_asset_changes(project_id: int | None = None):
    """资产变化巡检：每天对已发现资产做一次存活探测。

    为什么需要：安服是持续过程，客户资产每天都在变 —— 新开一个端口、
    多一个测试环境、某个服务下线。不巡检的话，报告永远是扫描那天的快照，
    客户三个月后拿到的还是「当时的结论」。

    这里只做存活状态对比（在线→离线、离线→在线），不发全量扫描：
    全量扫描成本高、有风险，应该由人决定什么时候做。
    """
    import asyncio
    import logging
    import httpx

    log = logging.getLogger("asset_monitor")
    from backend.models.asset import Asset
    from backend.models.project import Project

    changes = []
    try:
        with SyncSession() as db:
            q = db.query(Asset).filter(Asset.deleted_at.is_(None))
            if project_id:
                q = q.filter(Asset.project_id == project_id)
            assets = q.all()
            if not assets:
                log.info("[asset_monitor] 没有资产需要巡检")
                return {"checked": 0, "changes": 0}

            proj_names = {p.id: p.name for p in db.query(Project).all()}

            with httpx.Client(verify=False, follow_redirects=True, timeout=10,
                              headers={"User-Agent": "Mozilla/5.0 (compatible; RedScope-AssetMonitor)"}) as cli:
                for a in assets:
                    if a.protocol == "https":
                        url = a.url or f"https://{a.host}:{a.port}"
                    else:
                        url = a.url or f"http://{a.host}:{a.port}"
                    was = bool(a.is_alive)
                    try:
                        r = cli.get(url)
                        now_alive = r.status_code < 500
                    except Exception:
                        now_alive = False

                    if now_alive != was:
                        changes.append({
                            "project": proj_names.get(a.project_id, ""),
                            "host": a.host,
                            "port": a.port,
                            "from": was,
                            "to": now_alive,
                        })
                        a.is_alive = now_alive
                    if now_alive:
                        from datetime import datetime as _dt
                        a.last_seen_at = _dt.utcnow()
            db.commit()

        # 有变化才通知。每次都推「资产正常」会让人关掉通知。
        if changes:
            try:
                from backend.core.notify import notify_asset_change
                asyncio.run(notify_asset_change(changes))
            except Exception as e:
                log.warning(f"[asset_monitor] 通知发送失败: {e}")
            for c in changes:
                state = "恢复在线" if c["to"] else "离线"
                log.warning(f"[asset_monitor] {c['project']} {c['host']}:{c['port']} {state}")

        log.info(f"[asset_monitor] 巡检 {len(assets)} 个资产，{len(changes)} 个变化")
        return {"checked": len(assets), "changes": len(changes)}
    except Exception as e:
        log.error(f"[asset_monitor] 巡检失败: {e}", exc_info=True)
        return {"error": str(e)[:200]}