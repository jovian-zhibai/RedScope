from celery import Celery
from backend.config import get_settings

settings = get_settings()

celery_app = Celery(
    "redscope",
    broker=settings.redis_url,
    backend=settings.redis_url,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Shanghai",
    enable_utc=False,
    task_track_started=True,
    worker_max_tasks_per_child=100,
    task_soft_time_limit=3600,
    task_time_limit=7200,
)

# 定时任务。跑起来需要一个 celery beat 进程：
#   celery -A backend.tasks.celery_app beat -l info
celery_app.conf.beat_schedule = {
    # 每周一 09:00 出上周报告。只给「上周有新漏洞」的项目出，
    # 没新发现的静默跳过 —— 每周推「本周无发现」会让人关掉通知。
    "weekly-report": {
        "task": "backend.tasks.weekly_report.weekly_summary",
        "schedule": 60 * 60 * 24 * 7,          # 每周
        "options": {"expires": 3600},
    },
    # 资产存活巡检：每天 03:00 跑一次。
    # 挑凌晨是避开客户业务高峰，巡检本身虽然很轻，但没必要在白天发请求。
    "asset-monitor": {
        "task": "asset_monitor",
        "schedule": 60 * 60 * 24,
        "options": {"expires": 3600},
    },
    # 授权到期检查：每天 09:00。
    # 过期后继续扫是违法的事，不能靠人记 —— notify.py 里早就写了
    # notify_auth_expiring，但从来没人调用，等于空壳。
    "auth-expiry": {
        "task": "auth_expiry_check",
        "schedule": 60 * 60 * 24,
        "options": {"expires": 3600},
    },
}
from celery.schedules import crontab  # noqa: E402

celery_app.conf.beat_schedule["weekly-report"]["schedule"] = crontab(
    day_of_week=1, hour=9, minute=0
)
# 资产巡检固定凌晨 3 点，而不是「启动后每 24 小时」——
# 后者会随部署时间漂移，半夜重启一次就变成白天跑。
celery_app.conf.beat_schedule["asset-monitor"]["schedule"] = crontab(hour=3, minute=0)
celery_app.conf.beat_schedule["auth-expiry"]["schedule"] = crontab(hour=9, minute=0)

celery_app.autodiscover_tasks(["backend.tasks"])


# ── 僵死任务清理 ──────────────────────────────────────────
# 问题：worker 重启（部署、崩溃、OOM）会把正在跑的任务断开，
#      但数据库里状态还是 running，进度条永远停在某个百分比。
#      用户以为还在扫，实际早没了 —— 最恶劣的失败形态：静默假活。
# 做法：worker 启动时把「running 且 started_at 早于 2 小时」的任务标记失败。
#      2 小时这个阈值来自任务本身的 task_time_limit=7200，
#      超过它还没结束的，一定是前一个 worker 死掉留下的孤儿。
#      不能无条件清空所有 running —— 多 worker 部署时会互相误伤。
from celery.signals import worker_ready  # noqa: E402


@worker_ready.connect
def _cleanup_orphan_tasks(sender=None, **kwargs):
    """worker 启动时清理僵死任务。

    数据库是异步的（asyncpg），Celery worker 是同步进程，
    所以这里单独跑一个事件循环。
    """
    import asyncio
    import logging

    async def _run():
        from datetime import datetime, timedelta
        from sqlalchemy import select, update
        from backend.database import async_session
        from backend.models.scan_task import ScanTask

        cutoff = datetime.utcnow() - timedelta(seconds=60)
        async with async_session() as db:
            rows = (await db.execute(
                select(ScanTask.id).where(
                    ScanTask.status == "running", ScanTask.started_at < cutoff
                )
            )).scalars().all()
            if not rows:
                return []
            await db.execute(
                update(ScanTask).where(ScanTask.id.in_(rows)).values(
                    status="failed",
                    stopped_reason="任务中断：worker 重启或崩溃，未完成。请重新提交扫描。",
                    finished_at=datetime.utcnow(),
                )
            )
            await db.commit()
            return rows

    try:
        orphans = asyncio.run(_run())
        if orphans:
            logging.getLogger("celery").warning(
                f"[cleanup] 清理了 {len(orphans)} 个僵死任务: {orphans}"
            )
    except Exception as e:
        logging.getLogger("celery").error(f"[cleanup] 僵死任务清理失败: {e}")