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
}
celery_app.conf.beat_schedule["weekly-report"]["schedule"] = __import__("celery.schedules", fromlist=["crontab"]).crontab(
    day_of_week=1, hour=9, minute=0
)

celery_app.autodiscover_tasks(["backend.tasks"])
