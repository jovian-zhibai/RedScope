# 告警通知配置

严重漏洞和扫描完成可以自动推送到 IM。代码已就绪，只差一个 webhook 地址。

## 支持哪些渠道

| channel 值 | 平台 |
|---|---|
| `feishu` | 飞书 |
| `wecom` | 企业微信 |
| `dingtalk` | 钉钉 |
| `slack` | Slack |
| `telegram` | Telegram |

## 拿到 webhook 地址

### 飞书

1. 进目标群 → 右上角「设置」→「群机器人」
2. 「添加机器人」→ 选「自定义机器人」
3. 复制生成的 Webhook 地址，形如：
   `https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx-xxxx-xxxx`
4. （可选）安全设置里勾「签名校验」或「IP 白名单」，收紧权限

### 企业微信

1. 群 → 右键「管理群」→「群机器人」→「添加」
2. 复制 Webhook，形如 `https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxx`

### 钉钉

1. 群设置 →「智能群助手」→「添加机器人」→「自定义」
2. 复制 Webhook，形如 `https://oapi.dingtalk.com/robot/send?access_token=xxx`

## 填进 .env

```bash
NOTIFY_CHANNEL=feishu
NOTIFY_WEBHOOK_URL=https://open.feishu.cn/open-apis/bot/v2/hook/你的地址
```

改完重启：

```bash
docker compose up -d --force-recreate --no-deps backend celery_worker
```

## 什么时候会触发

| 场景 | 时机 | 内容 |
|---|---|---|
| 严重漏洞 | 扫描中发现 critical，**立即**推送 | 项目名 + 漏洞标题 + 等级 + 时间 |
| 扫描完成 | 每个扫描任务结束 | 任务名 + 发现漏洞数 |

临界阈值写在 `backend/tasks/scan_worker.py` 的 `_notify_critical_instant`：
只有 `severity == "critical"` 才即时推送，high 及以下进报告不打断。

## 消息长什么样

飞书（interactive 卡片）：

```
🚨 发现critical漏洞
项目: 客户A-外网渗透
漏洞: Apache Struts 2 - Remote Command Execution
等级: critical
时间: 2026-12-06 16:52:31
```

## 不配会怎样

不影响扫描。`notify_webhook_url` 为空时 `send_webhook` 直接返回，静默跳过。
报告照常生成，只是没有实时推送。

## 验证

配好后跑一次扫描，发现 critical 时应该几秒内收到推送。如果没收到：

```bash
# 看后端日志里有没有发送失败
docker logs redscope-backend-1 2>&1 | grep -i "notif\|webhook"
```

常见原因：webhook 地址错、机器人被移出群、群设置里开了「仅管理员可添加机器人」。
