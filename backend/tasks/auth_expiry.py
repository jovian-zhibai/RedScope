"""授权到期提醒。

为什么必须有：
    渗透测试的授权是**有期限**的。过期后再扫就是违法 ——
    这是安服行业最硬的一条线。客户不会天天记着自己的授权截止日，
    乙方更不能靠人肉提醒。

    原来 notify.py 里已经有 notify_auth_expiring 函数，但没有任何
    定时任务调用它 —— 等于写了个空壳。这里补上调度和执行。

策略：
- 每天 09:00 检查
- 授权剩余 7 天 / 3 天 / 1 天 / 已过期，各提醒一次
- 只提醒「进行中」的项目（已归档的不吵）
"""
import asyncio
import logging
from datetime import date, timedelta

from backend.tasks.celery_app import celery_app

logger = logging.getLogger("scan_worker")

# 提醒节点（天）。0 表示已过期当天
REMIND_DAYS = (7, 3, 1, 0)


@celery_app.task(name="auth_expiry_check")
def auth_expiry_check():
    """每天跑一次，检查授权即将到期或已过期的项目。"""
    try:
        result = asyncio.run(_check())
        return result
    except Exception as e:
        logger.error(f"[auth_expiry] 检查失败: {e}", exc_info=True)
        return {"error": str(e)[:200]}


async def _check():
    from sqlalchemy import select
    from backend.database import async_session
    from backend.models.project import Project

    today = date.today()
    hits = []

    async with async_session() as db:
        # 已软删的项目不用提醒 —— 客户已经不做了，再推授权到期是骚扰
        rows = (await db.execute(
            select(Project).where(Project.deleted_at == None)
        )).scalars().all()

    for p in rows:
        if not p.auth_end_date:
            continue
        # auth_end_date 可能是 date 也可能是 str（历史数据）
        end = p.auth_end_date
        if isinstance(end, str):
            try:
                end = date.fromisoformat(end[:10])
            except Exception:
                continue
        elif hasattr(end, "date"):
            end = end.date()

        days_left = (end - today).days

        if days_left < 0:
            # 已过期：只在过期后 7 天内提醒，之后不再吵
            if -7 <= days_left:
                hits.append({"project": p.name, "days": days_left, "expired": True})
        elif days_left in REMIND_DAYS:
            hits.append({"project": p.name, "days": days_left, "expired": False})

    if not hits:
        logger.info("[auth_expiry] 无即将到期项目")
        return {"checked": len(rows), "alerts": 0}

    # 发通知
    #
    # 注意：feishu_app（自建应用直发）**不需要 webhook**，它用
    # NOTIFY_FEISHU_APP_ID / SECRET / CHAT_ID 换 token 再发。
    # 原来写成 `if webhook:` 才发 —— 配了 feishu_app 但没配 webhook 时，
    # 检查算出了告警却一条都不发，日志里只有上面的 warning 行。
    # 判断条件要按 channel 来，不是按 webhook 是否有值。
    try:
        import os
        from backend.core.notify import notify_auth_expiring
        webhook = os.environ.get("NOTIFY_WEBHOOK_URL", "")
        channel = os.environ.get("NOTIFY_CHANNEL", "feishu_app")
        can_send = (
            channel in ("feishu_app", "wecom_app", "dingtalk_app")
            or bool(webhook)
        )
        if not can_send:
            logger.warning(
                f"[auth_expiry] 有 {len(hits)} 条告警但没配置通知渠道"
                f"（channel={channel}, webhook={'有' if webhook else '无'}）"
            )
        else:
            for h in hits:
                await notify_auth_expiring(webhook, channel, h["project"], h["days"])
                logger.info(f"[auth_expiry] 已发送通知: {h['project']}")
    except Exception as e:
        logger.warning(f"[auth_expiry] 通知发送失败: {e}")

    for h in hits:
        state = "已过期" if h["expired"] else f"剩 {h['days']} 天"
        logger.warning(f"[auth_expiry] {h['project']} 授权{state}")

    return {"checked": len(rows), "alerts": len(hits), "details": hits}