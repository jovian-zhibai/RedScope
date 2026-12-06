"""Notification system: sends alerts via webhook (WeCom, DingTalk, Feishu, Email)."""

import logging

logger = logging.getLogger(__name__)

import httpx
from enum import Enum


class NotifyChannel(str, Enum):
    WECOM = "wecom"
    DINGTALK = "dingtalk"
    FEISHU = "feishu"          # 群机器人 webhook
    FEISHU_APP = "feishu_app"  # 自建应用直发（不需要建群机器人）
    SLACK = "slack"
    TELEGRAM = "telegram"


async def send_webhook(channel: str, webhook_url: str, title: str, content: str):
    if channel == NotifyChannel.WECOM:
        await _send_wecom(webhook_url, title, content)
    elif channel == NotifyChannel.DINGTALK:
        await _send_dingtalk(webhook_url, title, content)
    elif channel == NotifyChannel.FEISHU:
        await _send_feishu(webhook_url, title, content)
    elif channel == NotifyChannel.FEISHU_APP:
        await _send_feishu_app(title, content)
    elif channel == NotifyChannel.SLACK:
        await _send_slack(webhook_url, title, content)
    elif channel == NotifyChannel.TELEGRAM:
        await _send_telegram(webhook_url, title, content)


async def _send_wecom(url: str, title: str, content: str):
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(url, json={
            "msgtype": "markdown",
            "markdown": {"content": f"### {title}\n{content}"},
        })


async def _send_dingtalk(url: str, title: str, content: str):
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(url, json={
            "msgtype": "markdown",
            "markdown": {"title": title, "text": f"### {title}\n{content}"},
        })


async def _send_feishu(url: str, title: str, content: str):
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(url, json={
            "msg_type": "interactive",
            "card": {
                "header": {"title": {"tag": "plain_text", "content": title}},
                "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": content}}],
            },
        })


async def _send_slack(url: str, title: str, content: str):
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(url, json={
            "text": f"*{title}*\n{content}",
        })


async def _send_telegram(url: str, title: str, content: str):
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(url, json={
            "text": f"<b>{title}</b>\n{content}",
            "parse_mode": "HTML",
        })


async def notify_critical_finding(webhook_url: str, channel: str, finding_title: str, severity: str, project_name: str):
    title = f"🚨 发现{severity}漏洞"
    content = (
        f"**项目**: {project_name}\n"
        f"**漏洞**: {finding_title}\n"
        f"**等级**: {severity}\n"
        f"**时间**: {{now}}"
    )
    from datetime import datetime
    content = content.replace("{now}", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    await send_webhook(channel, webhook_url, title, content)


async def notify_scan_complete(webhook_url: str, channel: str, task_name: str, vulns_found: int):
    title = "✅ 扫描任务完成"
    content = f"**任务**: {task_name}\n**发现漏洞**: {vulns_found} 个"
    await send_webhook(channel, webhook_url, title, content)


async def notify_auth_expiring(webhook_url: str, channel: str, project_name: str, days_left: int):
    title = "⚠️ 授权即将到期"
    content = f"**项目**: {project_name}\n**剩余天数**: {days_left} 天"
    await send_webhook(channel, webhook_url, title, content)


async def notify_asset_change(changes: list[dict]):
    """资产状态变化通知。

    只推变化（上线/下线），不推「巡检完成，一切正常」——
    每天一条「都正常」的通知，一周之内就没人看了。
    """
    if not changes:
        return
    offline = [c for c in changes if not c.get("to")]
    online = [c for c in changes if c.get("to")]

    lines = []
    if offline:
        lines.append(f"**离线 {len(offline)} 个**")
        for c in offline[:10]:
            lines.append(f"· {c.get('project','')} {c.get('host')}:{c.get('port')}")
    if online:
        lines.append(f"**恢复在线 {len(online)} 个**")
        for c in online[:10]:
            lines.append(f"· {c.get('project','')} {c.get('host')}:{c.get('port')}")

    title = f"⚠️ 资产变化 {len(changes)} 项"
    content = "\n".join(lines)

    import os
    channel = os.environ.get("NOTIFY_CHANNEL", "feishu_app")
    webhook = os.environ.get("NOTIFY_WEBHOOK_URL", "")
    try:
        if webhook:
            await send_webhook(channel, webhook, title, content)
        else:
            await _send_feishu_app(title, content)
    except Exception as e:
        import logging
        logging.getLogger("redscope.notify").warning(f"[notify] 资产变化通知失败: {e}")


async def _send_feishu_app(title: str, content: str):
    """自建应用直发。

    和群机器人 webhook 的区别：webhook 要在每个群手动加机器人；
    自建应用只要拿 app_id/app_secret 换 tenant_access_token，
    就能发到任意 chat_id，还能复用已有的应用权限。

    配置（.env）：
        NOTIFY_CHANNEL=feishu_app
        NOTIFY_FEISHU_APP_ID=cli_xxx
        NOTIFY_FEISHU_APP_SECRET=xxx
        NOTIFY_FEISHU_CHAT_ID=oc_xxx

    失败不抛异常：通知发不出去不该让扫描任务崩掉。
    """
    import os
    import logging
    logger = logging.getLogger("redscope.notify")

    app_id = os.environ.get("NOTIFY_FEISHU_APP_ID", "")
    app_secret = os.environ.get("NOTIFY_FEISHU_APP_SECRET", "")
    chat_id = os.environ.get("NOTIFY_FEISHU_CHAT_ID", "")

    if not (app_id and app_secret and chat_id):
        logger.debug("[notify] feishu_app 未配置，跳过")
        return

    base = os.environ.get("NOTIFY_FEISHU_BASE", "https://open.feishu.cn")

    async with httpx.AsyncClient(timeout=15) as client:
        # 换 token
        try:
            r = await client.post(
                f"{base}/open-apis/auth/v3/tenant_access_token/internal",
                json={"app_id": app_id, "app_secret": app_secret},
            )
            data = r.json()
            if data.get("code") != 0:
                logger.warning(f"[notify] 获取 token 失败: {data.get('msg')}")
                return
            token = data.get("tenant_access_token", "")
        except Exception as e:
            logger.warning(f"[notify] 获取 token 异常: {e}")
            return

        # 发卡片
        card = {
            "config": {"wide_screen_mode": True},
            "header": {
                "title": {"tag": "plain_text", "content": title},
                "template": "red" if "critical" in title or "严重" in title else "blue",
            },
            "elements": [
                {"tag": "div", "text": {"tag": "lark_md", "content": content}},
            ],
        }
        try:
            r2 = await client.post(
                f"{base}/open-apis/im/v1/messages?receive_id_type=chat_id",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "receive_id": chat_id,
                    "msg_type": "interactive",
                    "content": __import__("json").dumps(card, ensure_ascii=False),
                },
            )
            res = r2.json()
            if res.get("code") != 0:
                logger.warning(f"[notify] 发送失败: {res.get('msg')}")
            else:
                logger.info(f"[notify] 已发送: {res.get('data', {}).get('message_id')}")
        except Exception as e:
            logger.warning(f"[notify] 发送异常: {e}")