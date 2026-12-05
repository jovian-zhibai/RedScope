"""日志分析：离线解析访问日志，按规则找出攻击痕迹。

设计原则：
- 纯离线。不联网、不执行命令、不写目标。输入是文本，输出是命中列表。
- 只做"给人看的线索"，不做自动封禁。每条命中都带原始日志行，报告里要贴原文。
- 阈值类规则（暴力破解/高频）需要全量统计后再判，不能逐行判。

支持的格式：nginx/apache combined、JSON 行、CSV（逗号分隔，首行表头）。
"""
from __future__ import annotations

import csv
import io
import json
import re
from urllib.parse import unquote
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()

MAX_LINES = 200_000

# ── nginx / apache combined ──
NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# ── 规则库：pattern 命中即记一条 ──
PATTERN_RULES: list[dict[str, Any]] = [
    {
        "id": "sqli", "name": "SQL 注入", "level": "high",
        "patterns": [
            r"(?i)\bunion\b[\s\S]{0,30}\bselect\b",
            r"(?i)'\s*(or|and)\s+'?\d+'?\s*=\s*'?\d+",
            r"(?i)\bsleep\s*\(\s*\d+\s*\)",
            r"(?i)\bbenchmark\s*\(",
            r"(?i)information_schema",
            r"(?i)\bupdatexml\s*\(",
            r"(?i)\bwaitfor\s+delay\b",
        ],
    },
    {
        "id": "path_traversal", "name": "路径穿越", "level": "high",
        "patterns": [
            r"\.\./",
            r"(?i)%2e%2e%2f",
            r"(?i)%252e%252e",
            r"(?i)/etc/(passwd|shadow)",
            r"(?i)[/\\]windows[/\\]win\.ini",
            r"(?i)/proc/self/environ",
        ],
    },
    {
        "id": "webshell", "name": "WebShell 访问", "level": "critical",
        "patterns": [
            r"(?i)\.(jsp|jspx|php|asp|aspx)\?[^ ]*(cmd|exec|shell|pass)=",
            r"(?i)[?&](cmd|exec|command|shell|sys)=[^&\s]+",
            r"(?i)/(shell|cmd|backdoor|wso|c99|b374k)\.(php|jsp|asp)",
            r"(?i)javax\.servlet\.include",
        ],
    },
    {
        "id": "scanner", "name": "扫描器", "level": "medium",
        "patterns": [
            r"(?i)(sqlmap|nikto|nuclei|awvs|acunetix|nessus|appscan|w3af|dirbuster|gobuster|ffuf|masscan|zgrab)",
            r"(?i)(/.git/config|/.env|/wp-admin/|/phpmyadmin/|/actuator/env|/console/login)",
            r"(?i)\.(bak|old|swp|sql|tar\.gz)$",
        ],
    },
    {
        "id": "cmdi", "name": "命令注入", "level": "critical",
        "patterns": [
            r"[;|`]\s*(id|whoami|uname|cat\s+/etc|ls\s+-la|wget|curl)\b",
            r"\$\([^)]{1,60}\)",
            r"(?i)\|\s*(nc|bash|sh)\s",
            r"(?i)%0a(which|id|whoami)",
        ],
    },
    {
        "id": "xss", "name": "XSS 尝试", "level": "medium",
        "patterns": [
            r"(?i)<script[^>]*>",
            r"(?i)javascript\s*:",
            r"(?i)on(error|load|mouseover)\s*=",
        ],
    },
    {
        "id": "log4j", "name": "Log4Shell 探测", "level": "critical",
        "patterns": [
            r"(?i)\$\{(lower:)?j\$\{?[a-z]*\}?ndi\s*:",
            r"(?i)jndi:(ldap|rmi|dns|http)s?://",
        ],
    },
    {
        "id": "sensitive_file", "name": "敏感文件探测", "level": "medium",
        "patterns": [
            r"(?i)/(\.git/|\.svn/|\.DS_Store|web\.config|wp-config\.php)",
            r"(?i)(backup|dump|database)\.(sql|zip|tar\.gz|rar)$",
            r"(?i)/(id_rsa|\.ssh/|\.aws/credentials)",
        ],
    },
]

# 阈值规则
THRESHOLDS = {
    "bruteforce_401": 20,   # 同 IP 401/403 次数
    "high_freq": 500,       # 同 IP 总请求数
    "ua_abnormal": 400,     # UA 长度超过这个值算异常
}


class LogRequest(BaseModel):
    content: str = Field(..., description="日志原文；大文件请先截断或分段")
    format: str = Field("auto", description="auto | nginx | json | csv")
    max_hits: int = 500


def _parse_nginx_line(line: str) -> dict | None:
    m = NGINX_RE.match(line)
    if not m:
        return None
    d = m.groupdict()
    ts = None
    try:
        ts = datetime.strptime(d["time"].split()[0], "%d/%b/%Y:%H:%M:%S").isoformat()
    except Exception:
        ts = d.get("time")
    return {
        "ip": d["ip"], "ts": ts, "method": d["method"], "path": d["path"],
        "status": int(d["status"]), "ua": d.get("ua") or "", "raw": line,
    }


def _parse_json_line(line: str) -> dict | None:
    try:
        o = json.loads(line)
    except Exception:
        return None
    if not isinstance(o, dict):
        return None
    ip = o.get("remote_addr") or o.get("client_ip") or o.get("ip") or o.get("src_ip") or ""
    path = o.get("request_uri") or o.get("uri") or o.get("path") or o.get("url") or ""
    method = o.get("request_method") or o.get("method") or ""
    status = o.get("status") or o.get("status_code") or 0
    ua = o.get("http_user_agent") or o.get("user_agent") or o.get("ua") or ""
    ts = o.get("time_iso8601") or o.get("timestamp") or o.get("time") or ""
    if not ip and not path:
        return None
    try:
        status = int(status)
    except Exception:
        status = 0
    return {"ip": str(ip), "ts": str(ts), "method": str(method), "path": str(path),
            "status": status, "ua": str(ua), "raw": line}


def _detect_format(content: str) -> str:
    head = content[:4000]
    if head.lstrip().startswith("{") and '"' in head:
        return "json"
    if NGINX_RE.match(head.splitlines()[0]) if head.splitlines() else False:
        return "nginx"
    first = head.splitlines()[0] if head.splitlines() else ""
    if first.count(",") >= 3:
        return "csv"
    return "nginx"


def _parse_csv(content: str) -> list[dict]:
    out = []
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames:
        return out
    fields = {f.lower().strip(): f for f in reader.fieldnames}

    def pick(row, *names):
        for n in names:
            if n in fields:
                return row.get(fields[n], "") or ""
        return ""

    for row in reader:
        ip = pick(row, "ip", "remote_addr", "client_ip", "src_ip", "source_ip")
        path = pick(row, "path", "uri", "url", "request_uri", "request")
        status = pick(row, "status", "status_code", "code")
        ua = pick(row, "ua", "user_agent", "http_user_agent")
        ts = pick(row, "time", "timestamp", "date", "time_iso8601")
        if not ip and not path:
            continue
        try:
            status = int(status)
        except Exception:
            status = 0
        out.append({"ip": ip, "ts": ts, "method": "", "path": path,
                    "status": status, "ua": ua, "raw": ",".join(str(v) for v in row.values())})
    return out


@router.post("/log/analyze")
def analyze_log(req: LogRequest):
    """解析访问日志并按规则匹配。全部离线处理。"""
    content = req.content
    lines = content.splitlines()
    truncated = False
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES]
        truncated = True

    fmt = req.format if req.format != "auto" else _detect_format(content)

    parsed: list[dict] = []
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        rec = None
        if fmt == "nginx":
            rec = _parse_nginx_line(ln)
        elif fmt == "json":
            rec = _parse_json_line(ln)
        if rec:
            rec["_src"] = fmt
            parsed.append(rec)

    if fmt == "csv":
        parsed = _parse_csv(content)
        for r in parsed:
            r["_src"] = "csv"
        truncated = False

    if not parsed:
        return {
            "format": fmt, "parsed": 0, "skipped": len(lines),
            "error": "一行都没解析出来。检查格式选择是否正确（nginx / json / csv）。",
            "hits": [], "by_ip": [], "summary": {},
        }

    # ── 逐条规则匹配 ──
    compiled = [(r, [re.compile(p) for p in r["patterns"]]) for r in PATTERN_RULES]
    hits: list[dict] = []
    rule_hits: Counter = Counter()

    for rec in parsed:
        # 日志里的路径是 URL 编码的（union%20select、%2e%2e%2f），不解码正则永远匹配不上
        haystack = unquote(f"{rec['path']} {rec['ua']}")
        for rule, pats in compiled:
            for p in pats:
                if p.search(haystack):
                    hits.append({
                        "rule": rule["id"], "rule_name": rule["name"], "level": rule["level"],
                        "ip": rec["ip"], "ts": rec["ts"], "method": rec["method"],
                        "path": rec["path"][:300], "status": rec["status"],
                        "ua": rec["ua"][:120], "raw": rec["raw"][:600],
                    })
                    rule_hits[rule["id"]] += 1
                    break

    # ── 阈值规则 ──
    ip_total: Counter = Counter(r["ip"] for r in parsed)
    ip_auth_fail: Counter = Counter(r["ip"] for r in parsed if r["status"] in (401, 403))
    ip_ua = defaultdict(Counter)
    for r in parsed:
        ip_ua[r["ip"]][r["ua"]] += 1

    for ip, n in ip_auth_fail.items():
        if n >= THRESHOLDS["bruteforce_401"]:
            hits.append({
                "rule": "bruteforce", "rule_name": "暴力破解", "level": "high",
                "ip": ip, "ts": "", "method": "", "path": "",
                "status": 401, "ua": "",
                "raw": f"该 IP 出现 {n} 次 401/403 响应",
            })
            rule_hits["bruteforce"] += 1

    for ip, n in ip_total.items():
        if n >= THRESHOLDS["high_freq"]:
            hits.append({
                "rule": "high_freq", "rule_name": "高频访问", "level": "medium",
                "ip": ip, "ts": "", "method": "", "path": "",
                "status": 0, "ua": "",
                "raw": f"该 IP 共 {n} 次请求（总量 {len(parsed)}）",
            })
            rule_hits["high_freq"] += 1
        for ua, c in ip_ua[ip].items():
            if len(ua) > THRESHOLDS["ua_abnormal"]:
                hits.append({
                    "rule": "ua_abnormal", "rule_name": "异常 UA", "level": "low",
                    "ip": ip, "ts": "", "method": "", "path": "",
                    "status": 0, "ua": ua[:120],
                    "raw": f"UA 长度 {len(ua)} 字符",
                })
                rule_hits["ua_abnormal"] += 1
                break

    # ── 按 IP 聚合 ──
    by_ip_map: dict[str, dict] = {}
    for h in hits:
        d = by_ip_map.setdefault(h["ip"], {"ip": h["ip"], "count": 0, "rules": set(), "level": "low", "total_req": ip_total.get(h["ip"], 0)})
        d["count"] += 1
        d["rules"].add(h["rule_name"])
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        if order.get(h["level"], 9) < order.get(d["level"], 9):
            d["level"] = h["level"]
    by_ip = sorted(
        [{**v, "rules": sorted(v["rules"])} for v in by_ip_map.values()],
        key=lambda x: (-x["count"], x["ip"]),
    )

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    hits.sort(key=lambda h: (order.get(h["level"], 9), h["ts"] or ""))
    total_hits = len(hits)
    hits = hits[: req.max_hits]

    return {
        "format": fmt,
        "parsed": len(parsed),
        "skipped": len(lines) - len(parsed) if fmt != "csv" else 0,
        "truncated": truncated,
        "total_hits": total_hits,
        "returned": len(hits),
        "summary": dict(rule_hits),
        "by_ip": by_ip[:50],
        "hits": hits,
        "levels": {
            lv: sum(1 for h in hits if h["level"] == lv)
            for lv in ("critical", "high", "medium", "low")
        },
    }


@router.get("/log/rules")
def log_rules():
    return {
        "pattern_rules": [
            {"id": r["id"], "name": r["name"], "level": r["level"], "pattern_count": len(r["patterns"])}
            for r in PATTERN_RULES
        ],
        "thresholds": THRESHOLDS,
        "formats": ["nginx", "json", "csv"],
    }