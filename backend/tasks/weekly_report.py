"""周报任务：每周一早上把上周的扫描结果汇总成报告，自动发出去。

设计取舍：
- 不按「所有项目」出一份大报告，而是**每个有新增漏洞的项目各出一份**。
  客户要的是自己那份，不是别人的。
- 只统计上周（周一 00:00 到周日 23:59），不重复发历史。
- 没有新漏洞的项目不发 —— 每周都推「本周无发现」会让人直接关掉通知。
"""

from datetime import datetime, timedelta
from celery import shared_task
import logging

logger = logging.getLogger("redscope.weekly")


def _last_week_range() -> tuple[datetime, datetime]:
    """返回上周的起始和结束时间（周一 00:00 至 本周一 00:00）。"""
    now = datetime.now()
    this_monday = (now - timedelta(days=now.weekday())).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    last_monday = this_monday - timedelta(days=7)
    return last_monday, this_monday


@shared_task(name="backend.tasks.weekly_report.weekly_summary")
def weekly_summary():
    """遍历项目，给上周有新漏洞的每个项目生成报告。"""
    from sqlalchemy import select, func
    from backend.database_sync import SyncSession
    from backend.models import Project, Finding, ScanTask, Report

    db = SyncSession()
    try:
        start, end = _last_week_range()
        logger.info(f"[weekly] 统计区间: {start.date()} ~ {end.date()}")

        # 找出上周有新漏洞的项目
        rows = db.execute(
            select(Finding.project_id, func.count(Finding.id))
            .where(Finding.created_at >= start, Finding.created_at < end)
            .group_by(Finding.project_id)
        ).all()

        if not rows:
            logger.info("[weekly] 上周无新增漏洞，不生成报告")
            return {"projects": 0, "reason": "no_findings"}

        generated = []
        for project_id, count in rows:
            project = db.get(Project, project_id)
            if not project:
                continue

            # 按等级统计，给通知用
            sev_rows = db.execute(
                select(Finding.severity, func.count(Finding.id))
                .where(Finding.project_id == project_id,
                       Finding.created_at >= start,
                       Finding.created_at < end)
                .group_by(Finding.severity)
            ).all()
            sev_map = {s: c for s, c in sev_rows}
            critical = sev_map.get("critical", 0)

            # 生成报告（复用现有生成链路）
            try:
                from backend.core.report_generator import ReportGenerator
                gen = ReportGenerator(db, project_id)
                report = Report(
                    project_id=project_id,
                    title=f"{project.name} 周报（{start:%m-%d} ~ {(end - timedelta(days=1)):%m-%d}）",
                    report_type="weekly",
                )
                db.add(report)
                db.flush()
                path = gen.generate_docx()
                report.file_path = path
                report.generated_at = datetime.now()
                db.commit()
                generated.append({"project": project.name, "report_id": report.id,
                                  "findings": count, "critical": critical})
                logger.info(f"[weekly] {project.name}: {count} 条漏洞，报告 {report.id}")
            except Exception as e:
                db.rollback()
                logger.error(f"[weekly] {project.name} 报告生成失败: {e}")

        return {"projects": len(generated), "generated": generated}
    finally:
        db.close()
