"""告警分析（降噪与处置排序）。

和日志分析的区别要说清：
- 日志分析：给的是**原始访问日志**，任务是"从里面找出攻击痕迹"。
- 告警分析：给的是**已经告过警的数据**（WAF/EDR/态势感知导出），任务是"判断哪些是真的，
  哪些可以关"。客户一次给几千条，人肉看不过来，先按可利用性和频次排序。

本模块做的事：字段自动识别 → 级别归一化 → 按规则/来源聚合 → 误报候选标注 → 处置建议。
不做的事：不自动关告警（要人拍板），不重放 payload。
"""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()

MAX_ROWS = 100_000

# ── 列名自动映射（中英文、各种导出工具 naming 都认）──
FIELD_ALIASES: dict[str, list[str]] = {
    "time": ["time", "timestamp", "date", "occur_time", "event_time", "时间", "发生时间", "告警时间", "触发时间"],
    "src_ip": ["src_ip", "source_ip", "src", "client_ip", "remote_addr", "source", "源ip", "源地址", "攻击ip", "来源ip"],
    "dst_ip": ["dst_ip", "dest_ip", "destination", "target", "dst", "目的ip", "目标", "目标ip", "受害ip", "受攻击ip"],
    "rule": ["rule", "rule_name", "signature", "alert", "event", "threat", "attack_type", "规则", "规则名称", "告警名称", "威胁类型", "攻击类型"],
    "level": ["level", "severity", "risk", "priority", "risk_level", "级别", "严重程度", "风险等级", "告警级别"],
    "payload": ["payload", "detail", "raw", "request", "url", "uri", "match", "内容", "详情", "请求", "url路径", "命中内容"],
    "action": ["action", "disposition", "status", "处置", "处置动作", "处理结果", "动作"],
}

LEVEL_MAP = {
    "critical": "critical", "严重": "critical", "紧急": "critical", "致命": "critical", "5": "critical", "p0": "critical",
    "high": "high", "高": "high", "高危": "high", "高危险": "high", "4": "high", "p1": "high",
    "medium": "medium", "中": "medium", "中危": "medium", "中风险": "medium", "3": "medium", "p2": "medium",
    "low": "low", "低": "low", "低危": "low", "提示": "low", "2": "low", "p3": "low", "1": "low",
    "info": "info", "信息": "info", "通知": "info",
}

# 命中这些规则的告警大概率是误报或低价值：监控探针、健康检查、漏洞扫描器自检
FALSE_POSITIVE_HINTS = [
    (r"(?i)(uptime|pingdom|监控|巡检|健康检查|healthcheck|heartbeat)", "监控/健康检查流量"),
    (r"(?i)(nmap|masscan|zgrab|扫描器|漏扫|扫描任务)", "内网扫描器自检"),
    (r"(?i)(nuclei|awvs|acunetix|nessus|appscan)", "安全设备自检流量"),
    (r"(?i)(cdn|akamai|cloudflare|回源)", "CDN 回源流量"),
    (r"(?i)(爬虫|spider|baiduspider|googlebot|bingbot)", "搜索引擎爬虫"),
    (r"(?i)(pentest|渗透测试|红队|攻防演练|authorized)", "已在授权范围内的测试流量"),
]

# 高价值信号：这些规则一旦命中，通常真有问题
HIGH_VALUE_HINTS = [
    (r"(?i)(webshell|冰蝎|哥斯拉|behinder|godzilla)", "WebShell 通信"),
    (r"(?i)(sql.?inject|注入)", "注入攻击"),
    (r"(?i)(rce|命令执行|code.?exec)", "命令执行"),
    (r"(?i)(反序列化|deserial)", "反序列化"),
    (r"(?i)(越权|unauthorized.?access|bola|idor)", "越权访问"),
    (r"(?i)(暴力破解|brute.?force|爆破)", "暴力破解"),
    (r"(?i)(横向|lat.*move|psexec|wmiexec)", "横向移动"),
    (r"(?i)(挖矿|miner|xmrig)", "挖矿"),
    (r"(?i)(勒索|ransom)", "勒索软件"),
]


class AlertRequest(BaseModel):
    content: str = Field(..., description="告警导出内容（CSV 或 JSON 数组）")
    format: str = Field("auto", description="auto | csv | json")
    max_items: int = 500


def _norm_level(raw: str) -> str:
    s = str(raw).strip().lower()
    if s in LEVEL_MAP:
        return LEVEL_MAP[s]
    for k, v in LEVEL_MAP.items():
        if k and k in s:
            return v
    return "medium"


def _pick(row: dict, field: str) -> str:
    for alias in FIELD_ALIASES.get(field, []):
        for k in row:
            if str(k).strip().lower() == alias:
                return str(row[k] or "").strip()
    return ""


def _detect_columns(rows: list[dict]) -> dict[str, str]:
    """返回 字段 → 实际列名 的映射。"""
    if not rows:
        return {}
    keys = [str(k).strip() for k in rows[0].keys()]
    out = {}
    for field, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            for k in keys:
                if k.lower() == alias:
                    out[field] = k
                    break
            if field in out:
                break
    return out


def _classify(row: dict, cols: dict) -> dict:
    rule = _pick(row, "rule")
    payload_txt = _pick(row, "payload")
    text = f"{rule} {payload_txt}"

    fp = None
    for pat, reason in FALSE_POSITIVE_HINTS:
        if re.search(pat, text):
            fp = reason
            break

    hv = None
    for pat, reason in HIGH_VALUE_HINTS:
        if re.search(pat, text):
            hv = reason
            break

    return {"false_positive_hint": fp, "high_value": hv}


@router.post("/alert/triage")
def alert_triage(req: AlertRequest):
    """告警降噪与处置排序。"""
    content = req.content.strip()
    fmt = req.format
    rows: list[dict] = []

    if fmt == "auto":
        fmt = "json" if content[:1] in "[{" else "csv"

    try:
        if fmt == "json":
            data = json.loads(content)
            if isinstance(data, dict):
                data = data.get("data") or data.get("items") or data.get("alerts") or [data]
            rows = [r for r in data if isinstance(r, dict)][:MAX_ROWS]
        else:
            reader = csv.DictReader(io.StringIO(content))
            rows = [r for r in reader][:MAX_ROWS]
    except Exception as e:
        return {"error": f"解析失败：{e}", "rows": 0}

    if not rows:
        return {"error": "没有解析出任何告警行。检查分隔符或 JSON 结构。", "rows": 0}

    cols = _detect_columns(rows)
    if "rule" not in cols and "src_ip" not in cols:
        return {
            "error": "认不出列名。至少需要「规则名」或「源 IP」一列。",
            "detected_columns": cols,
            "available_columns": [str(k) for k in rows[0].keys()],
        }

    # 逐条标准化
    items = []
    for r in rows:
        rule = _pick(r, "rule") or "(未命名规则)"
        level = _norm_level(_pick(r, "level"))
        src = _pick(r, "src_ip")
        dst = _pick(r, "dst_ip")
        ts = _pick(r, "time")
        payload = _pick(r, "payload")
        cls = _classify(r, cols)
        items.append({
            "rule": rule, "level": level, "src_ip": src, "dst_ip": dst,
            "ts": ts, "payload": payload[:300],
            **cls,
        })

    # 按 规则 × 源IP 聚合
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for it in items:
        groups[(it["rule"], it["src_ip"])].append(it)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    grouped = []
    for (rule, src), g in groups.items():
        first = g[0]
        # 组内取最高级
        lv = min((x["level"] for x in g), key=lambda x: order.get(x, 9))
        # 排序分：高价值加分，误报减分
        score = order.get(lv, 9) * 10 - min(len(g), 20)
        if first["high_value"]:
            score -= 25
        if first["false_positive_hint"]:
            score += 30
        grouped.append({
            "rule": rule,
            "level": lv,
            "src_ip": src,
            "count": len(g),
            "dst_ips": sorted({x["dst_ip"] for x in g if x["dst_ip"]})[:5],
            "first_seen": min((x["ts"] for x in g if x["ts"]), default=""),
            "last_seen": max((x["ts"] for x in g if x["ts"]), default=""),
            "high_value": first["high_value"],
            "false_positive_hint": first["false_positive_hint"],
            "sample_payload": first["payload"],
            "priority_score": score,
        })

    grouped.sort(key=lambda x: (x["priority_score"], -x["count"]))

    # 处置建议
    must_check = [g for g in grouped if not g["false_positive_hint"] and (g["high_value"] or g["level"] in ("critical", "high"))]
    likely_fp = [g for g in grouped if g["false_positive_hint"]]
    rest = [g for g in grouped if g not in must_check and g not in likely_fp]

    by_rule = Counter(i["rule"] for i in items)
    by_src = Counter(i["src_ip"] for i in items if i["src_ip"])

    return {
        "rows": len(rows),
        "groups": len(grouped),
        "detected_columns": cols,
        "levels": {lv: sum(1 for i in items if i["level"] == lv) for lv in ("critical", "high", "medium", "low", "info")},
        "summary": {
            "must_check": len(must_check),
            "likely_false_positive": len(likely_fp),
            "other": len(rest),
        },
        "top_rules": [{"rule": r, "count": c} for r, c in by_rule.most_common(15)],
        "top_sources": [{"ip": ip, "count": c} for ip, c in by_src.most_common(15)],
        "must_check": must_check[: req.max_items],
        "likely_false_positive": likely_fp[:100],
        "other": rest[:100],
        "note": "「必须核查」= 高价值信号或高危且不像误报；「疑似误报」只是可疑，关之前仍需确认。",
    }


@router.get("/alert/rules")
def alert_rules():
    return {
        "fields": list(FIELD_ALIASES.keys()),
        "false_positive_hints": [{"pattern": p, "reason": r} for p, r in FALSE_POSITIVE_HINTS],
        "high_value_hints": [{"pattern": p, "reason": r} for p, r in HIGH_VALUE_HINTS],
        "formats": ["csv", "json"],
    }