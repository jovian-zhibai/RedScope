#!/usr/bin/env python3
"""造一份演示数据，用来检查界面在「有数据」时的样子。

为什么需要它
------------
空库里的界面永远「看着还行」：统计条全是 0、趋势图只有一条线、表格只有一行，
根本看不出信息密度、对齐、换行、长文案这些问题。演示数据是走查的前提。

数据怎么造
----------
- 项目 / 资产 / 漏洞走真实 API（顺便验证接口能用）
- 扫描历史和发现时间直接改库：扫描不能真跑（要几分钟且依赖引擎），
  发现时间要铺开 30 天才有趋势 —— 这两件事 API 给不了
- 所有项目名以「演示 ·」开头，`--purge` 一次性删掉，不碰真实项目

用法
----
    python3 scripts/seed_demo_data.py            # 造数据
    python3 scripts/seed_demo_data.py --purge    # 删掉所有「演示 ·」项目
"""

from __future__ import annotations

import argparse
import json
import random
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
API = "http://127.0.0.1:8000/api/v1"
DB_CONTAINER = "redscope-db-1"
DB_USER = "redscope"
DB_NAME = "redscope"
PREFIX = "演示 · "

rng = random.Random(20261207)  # 固定种子：每次造出来的数据一样，方便对比截图


# ── HTTP ────────────────────────────────────────────────────


def call(method: str, path: str, token: str | None = None, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{API}{path}", data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="ignore")[:200]
        raise SystemExit(f"{method} {path} -> HTTP {e.code}: {detail}")


def admin_login(user: str, password: str) -> str:
    return call("POST", "/auth/login", body={"username": user, "password": password})["access_token"]


def read_init_password() -> str:
    raw = (ROOT / "data" / "init-password").read_text(errors="ignore")
    m = re.search(r"密码[:：]\s*(\S+)", raw)
    if not m:
        raise SystemExit("data/init-password 里找不到密码行，用 --password 指定")
    return m.group(1)


# ── SQL（直接改库：扫描历史与发现时间）─────────────────────


def psql(sql: str) -> str:
    proc = subprocess.run(
        ["docker", "exec", "-i", DB_CONTAINER, "psql", "-U", DB_USER, "-d", DB_NAME, "-v", "ON_ERROR_STOP=1", "-t", "-A"],
        input=sql.encode(),
        capture_output=True,
    )
    if proc.returncode != 0:
        raise SystemExit("psql 失败：" + proc.stderr.decode(errors="ignore")[:400])
    return proc.stdout.decode()


def q(s: str) -> str:
    """单引号转义，演示数据里没有不可控内容，但别养成裸拼的习惯。"""
    return "'" + s.replace("'", "''") + "'"


# ── 数据 ────────────────────────────────────────────────────

PROJECTS = [
    {
        "name": PREFIX + "某银行内网评估",
        "mode": "combat",
        "client_name": "某城商行",
        "auth_end": 5,          # 5 天后到期 → 触发「7 天内到期」
        "hosts": [
            ("10.20.8.11", "tomcat", 8080, "Tomcat 8.5.32", "critical"),
            ("10.20.8.12", "nginx", 80, "nginx 1.18", "normal"),
            ("10.20.8.15", "ssh", 22, "OpenSSH 7.4", "critical"),
            ("10.20.8.21", "mysql", 3306, "MySQL 5.7.29", "critical"),
            ("10.20.8.24", "redis", 6379, "Redis 5.0.7", "normal"),
            ("10.20.8.31", "spring", 8090, "Spring Boot 2.1", "normal"),
            ("10.20.8.35", "jenkins", 8080, "Jenkins 2.190", "normal"),
            ("10.20.8.42", "smb", 445, "Windows Server 2012 R2", "critical"),
            ("10.20.8.51", "gitlab", 80, "GitLab 13.2", "normal"),
            ("10.20.8.60", "ftp", 21, "vsftpd 3.0.3", "low"),
        ],
        "findings": [
            ("Apache Tomcat AJP 文件包含漏洞", "rce", "critical", 9.8, "nuclei"),
            ("MySQL 弱口令 root/123456", "weak_password", "critical", 9.1, "hydra"),
            ("Spring Boot Actuator 未授权访问", "unauthorized", "critical", 9.0, "nuclei"),
            ("Redis 未授权访问写入 SSH 公钥", "unauthorized", "critical", 9.4, "nuclei"),
            ("SMB 永恒之蓝 MS17-010", "rce", "high", 8.1, "nmap"),
            ("Jenkins 未授权脚本执行", "rce", "high", 8.8, "nuclei"),
            ("GitLab 任意文件读取", "fileread", "high", 7.5, "nuclei"),
            ("SQL 注入（/api/order/list）", "sqli", "high", 8.2, "sqlmap"),
            ("越权访问他人订单（BOLA）", "bola", "high", 7.4, "手动测试"),
            ("SSH 弱口令 root/Admin@123", "weak_password", "high", 8.0, "hydra"),
            ("备份文件 db_backup.sql 可下载", "infoleak", "high", 7.0, "dirsearch"),
            ("存储型 XSS（留言板）", "xss", "medium", 6.1, "nuclei"),
            ("目录遍历 /static/../../etc/passwd", "traversal", "medium", 5.3, "dirsearch"),
            ("SSRF（图片抓取接口）", "ssrf", "medium", 6.5, "手动测试"),
            ("任意文件上传（头像接口）", "upload", "medium", 6.8, "手动测试"),
            ("CORS 配置不当导致跨域读取", "cors", "medium", 5.0, "nuclei"),
            ("登录接口无频率限制", "bruteforce", "medium", 5.1, "手动测试"),
            ("未设置 HttpOnly 的会话 Cookie", "misconfig", "medium", 4.3, "nuclei"),
            ("TLS 支持弱加密套件", "tls", "low", 3.7, "nmap"),
            ("服务器版本信息泄露", "infoleak", "low", 3.1, "nmap"),
            ("缺少 X-Frame-Options", "misconfig", "low", 2.6, "nuclei"),
            ("FTP 允许匿名登录", "misconfig", "low", 3.4, "nmap"),
        ],
    },
    {
        "name": PREFIX + "某制造企业外网",
        "mode": "combat",
        "client_name": "某智能制造",
        "auth_end": -2,         # 已过期 → 触发「授权已过期」
        "hosts": [
            ("203.0.113.21", "nginx", 443, "nginx 1.20", "critical"),
            ("203.0.113.24", "weblogic", 7001, "WebLogic 12.2.1", "critical"),
            ("203.0.113.31", "vpn", 443, "Sangfor SSL VPN", "critical"),
            ("203.0.113.44", "exchange", 443, "Exchange 2016", "normal"),
            ("203.0.113.52", "ftp", 21, "FileZilla Server", "normal"),
            ("203.0.113.60", "jumpserver", 8080, "JumpServer 2.6", "normal"),
            ("203.0.113.71", "gitlab", 443, "GitLab 14.3", "normal"),
            ("203.0.113.80", "oa", 80, "致远 OA A8", "critical"),
        ],
        "findings": [
            ("WebLogic 反序列化 RCE（CVE-2021-2394）", "rce", "critical", 9.8, "nuclei"),
            ("SSL VPN 任意用户登录", "authbypass", "critical", 9.6, "nuclei"),
            ("Exchange ProxyShell 远程执行", "rce", "critical", 9.8, "nuclei"),
            ("致远 OA 未授权文件上传", "upload", "critical", 9.0, "nuclei"),
            ("JumpServer 未授权访问", "unauthorized", "high", 7.5, "nuclei"),
            ("GitLab 私有仓库信息泄露", "infoleak", "high", 7.2, "手动测试"),
            ("FTP 弱口令（ftp/ftp）", "weak_password", "high", 7.8, "hydra"),
            ("OA 系统 SQL 注入", "sqli", "high", 8.1, "sqlmap"),
            ("VPN 门户拒绝服务", "dos", "medium", 5.5, "手动测试"),
            ("管理后台暴露在公网", "misconfig", "medium", 5.0, "nmap"),
            ("示例页 /examples 可访问", "infoleak", "low", 3.0, "nuclei"),
        ],
    },
    {
        "name": PREFIX + "DVWA 靶场复现",
        "mode": "range",
        "client_name": "内部靶场",
        "auth_end": 60,
        "hosts": [
            ("127.0.0.1", "dvwa", 8082, "DVWA 1.10", "normal"),
            ("127.0.0.1", "juice", 3000, "OWASP Juice Shop", "normal"),
        ],
        "findings": [
            ("DVWA SQL 注入（low）", "sqli", "high", 8.0, "sqlmap"),
            ("DVWA 反射型 XSS", "xss", "medium", 6.1, "nuclei"),
            ("DVWA 命令注入", "rce", "high", 8.4, "手动测试"),
            ("Juice Shop 越权查看他人购物车", "bola", "high", 7.4, "手动测试"),
            ("Juice Shop 用户枚举", "infoleak", "low", 3.5, "手动测试"),
            ("DVWA 文件包含", "lfi", "medium", 5.8, "nuclei"),
        ],
    },
]

STATUS_MIX = ["unfixed"] * 8 + ["fixing"] * 2 + ["retest_pending"] * 2 + ["fixed"] * 2 + ["reopen"]
CONFIDENCE = ["high", "medium", "medium", "low"]


def seed(token: str) -> None:
    existing = {p["name"]: p["id"] for p in call("GET", "/projects", token).get("items", [])}
    today = date.today()

    for spec in PROJECTS:
        name = spec["name"]
        if name in existing:
            pid = existing[name]
            print(f"· 项目已存在，跳过创建：{name} (#{pid})")
        else:
            proj = call("POST", "/projects", token, {
                "name": name,
                "mode": spec["mode"],
                "client_name": spec["client_name"],
                "description": "演示数据，可用 scripts/seed_demo_data.py --purge 删除",
                "auth_start_date": (today - timedelta(days=20)).isoformat(),
                "auth_end_date": (today + timedelta(days=spec["auth_end"])).isoformat(),
                "scan_intensity": "standard",
                "max_concurrency": 50,
            })
            pid = proj["id"]
            print(f"· 新建项目：{name} (#{pid})")

        # 资产：已有资产就认为这个演示项目已经灌过，跳过（脚本要能反复跑）
        had_assets = bool(call("GET", f"/projects/{pid}/assets", token).get("items"))
        if had_assets:
            print("  已存在资产，跳过资产与漏洞（避免重复）")
            asset_ids = []
            seeded_before = True
        else:
            seeded_before = False
            asset_ids = []
        for host, app, port, server, importance in ([] if seeded_before else spec["hosts"]):
            try:
                a = call("POST", f"/projects/{pid}/assets", token, {
                    "asset_type": "ip",
                    "host": host,
                    "port": port,
                    "application": app,
                    "server": server,
                    "importance": importance,
                })
                asset_ids.append(a.get("id"))
            except SystemExit as e:
                print("  资产跳过：", e)
        if not seeded_before:
            print(f"  资产 {len(asset_ids)} 个")

        # 漏洞
        made = 0
        for title, vtype, sev, cvss, found_by in ([] if seeded_before else spec["findings"]):
            aid = rng.choice(asset_ids) if asset_ids and rng.random() > 0.15 else None
            try:
                call("POST", f"/projects/{pid}/findings", token, {
                    "title": title,
                    "vuln_type": vtype,
                    "severity": sev,
                    "cvss_score": cvss,
                    "asset_id": aid,
                    "found_by": found_by,
                    "description": f"{title}，由 {found_by} 在授权范围内发现。",
                    "detail": "演示数据：此处应写复现步骤与关键请求响应。",
                    "solution": "升级到已修复版本；无法升级时在边界设备上加访问控制。",
                    "evidence": {"target": f"http://{spec['hosts'][0][0]}:{spec['hosts'][0][2]}/"},
                })
                made += 1
            except SystemExit as e:
                print("  漏洞跳过：", e)
        if not seeded_before:
            print(f"  漏洞 {made} 条")

    # 时间铺开 + 状态分布 + 扫描历史（这几件 API 给不了，直接改库）
    sql = []
    sql.append("-- 发现时间铺开 28 天：没有时间分布，趋势图就是一个点")
    sql.append(f"""
WITH t AS (
  SELECT f.id, row_number() OVER (ORDER BY f.id) AS rn, count(*) OVER () AS total
  FROM findings f JOIN projects p ON p.id = f.project_id
  WHERE p.name LIKE {q(PREFIX + '%')} AND f.deleted_at IS NULL
)
UPDATE findings f
SET created_at = now() - ((28 - (t.rn * 27.0 / greatest(t.total, 1)))::int || ' days')::interval
                  - ((t.rn * 37 % 1440) || ' minutes')::interval,
    updated_at = now()
FROM t WHERE f.id = t.id;
""")
    sql.append("-- 状态按固定比例分布，保证列表页能看出状态差异")
    sql.append(f"""
WITH t AS (
  SELECT f.id, row_number() OVER (ORDER BY f.id) AS rn
  FROM findings f JOIN projects p ON p.id = f.project_id
  WHERE p.name LIKE {q(PREFIX + '%')} AND f.deleted_at IS NULL
)
UPDATE findings f
SET fix_status = (ARRAY['unfixed','unfixed','unfixed','unfixed','fixing','unfixed','retest_pending','unfixed','fixed','unfixed','reopen','unfixed'])[1 + (t.rn % 12)],
    is_verified = (t.rn % 12) IN (7, 8),
    confidence = (ARRAY['high','medium','medium','low'])[1 + (t.rn % 4)],
    confidence_reason = CASE (t.rn % 4)
      WHEN 0 THEN '多引擎交叉命中，证据可复现'
      WHEN 1 THEN '单引擎命中，响应特征自洽'
      WHEN 2 THEN '单引擎命中，未见二次确认'
      ELSE '仅路径存在，未验证利用' END,
    combined_risk_score = least(10, greatest(1, (f.cvss_score * 0.8 + (t.rn % 3))::numeric(3,1)))
FROM t WHERE f.id = t.id;
""")

    sql.append("-- 复测记录：定时线要「发现 vs 复测」两条线，没有复测时间第二条永远是 0")
    sql.append(f"""
WITH t AS (
  SELECT f.id, row_number() OVER (ORDER BY f.id) AS rn
  FROM findings f JOIN projects p ON p.id = f.project_id
  WHERE p.name LIKE {q(PREFIX + '%')} AND f.deleted_at IS NULL
    AND f.fix_status IN ('fixed','retest_pending')
)
UPDATE findings f
SET retested_at = now() - ((t.rn * 2) || ' days')::interval,
    retest_result = CASE WHEN t.rn % 3 = 1 THEN 'persist' ELSE 'fixed' END,
    is_verified = TRUE
FROM t WHERE f.id = t.id;
""")

    # 扫描历史：直接插表，不真跑
    sql.append("-- 扫描历史：完成 / 失败 / 中止 / 进行中，带引擎错误，用来验「扫描健康度」")
    for spec in PROJECTS:
        pname = spec["name"]
        runs = {
            PREFIX + "某银行内网评估": [
                ("内网全量扫描", "deep", "completed", 100, 12, 18, 6, None),
                ("外网旁站发现", "standard", "completed", 100, 8, 9, 3, None),
                ("内网补充扫描", "standard", "failed", 42, 10, 4, 0,
                 "nuclei: dial tcp 10.20.8.42:445: connect: connection refused"),
                ("Tomcat 专项", "quick", "completed", 100, 3, 3, 2, None),
                ("数据库段扫描", "standard", "failed", 18, 6, 1, 0,
                 "nmap: failed to resolve target list: 10.20.9.0/24 in scope?"),
                ("新一轮内网扫描", "deep", "running", 46, 12, 6, 1, None),
            ],
            PREFIX + "某制造企业外网": [
                ("外网资产盘点", "standard", "completed", 100, 8, 8, 2, None),
                ("边界设备深挖", "deep", "completed", 100, 8, 8, 4, None),
                ("VPN 专项", "quick", "stopped", 60, 1, 1, 0, None),
            ],
            PREFIX + "DVWA 靶场复现": [
                ("靶场回归", "standard", "completed", 100, 2, 2, 5, None),
                ("靶场回归（二）", "standard", "completed", 100, 2, 2, 1, None),
            ],
        }[pname]
        for i, (tname, strat, status, prog, total, scanned, vulns, err) in enumerate(runs):
            days = 1 + i * 2
            started = f"now() - interval '{days} days' - interval '26 minutes'"
            finished = "NULL" if status == "running" else f"now() - interval '{days} days'"
            stop = q("目标越界，已拦截") if status == "stopped" else "NULL"
            sql.append(f"""
INSERT INTO scan_tasks (project_id, task_name, scan_strategy, engines, status, progress,
                        total_targets, scanned_count, vulns_found, started_at, finished_at,
                        stopped_reason, created_at)
SELECT p.id, {q(tname)}, {q(strat)}, '["nmap","nuclei"]'::jsonb, {q(status)}, {prog},
       {total}, {scanned}, {vulns}, {started}, {finished}, {stop}, {started}
FROM projects p WHERE p.name = {q(pname)}
  AND NOT EXISTS (SELECT 1 FROM scan_tasks s WHERE s.project_id = p.id AND s.task_name = {q(tname)});
""")
            if err:
                sql.append(f"""
INSERT INTO engine_runs (scan_task_id, engine_name, status, vulns_found, started_at, finished_at, error_message)
SELECT s.id, 'nuclei', 'failed', 0, s.started_at, s.finished_at, {q(err)}
FROM scan_tasks s JOIN projects p ON p.id = s.project_id
WHERE p.name = {q(pname)} AND s.task_name = {q(tname)}
  AND NOT EXISTS (SELECT 1 FROM engine_runs e WHERE e.scan_task_id = s.id);
""")

    psql("\n".join(sql))
    print("· 时间分布 / 状态分布 / 扫描历史：已写入")


def purge(token: str) -> None:
    items = call("GET", "/projects", token).get("items", [])
    targets = [p for p in items if p["name"].startswith(PREFIX)]
    if not targets:
        print("没有演示项目需要删除")
        return
    for p in targets:
        call("DELETE", f"/projects/{p['id']}", token)
        print(f"· 已删除：{p['name']} (#{p['id']})")


def main() -> int:
    ap = argparse.ArgumentParser(description="造 / 删 RedScope 演示数据")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=None)
    ap.add_argument("--purge", action="store_true", help="删除所有「演示 ·」开头的项目")
    args = ap.parse_args()

    token = admin_login(args.user, args.password or read_init_password())
    if args.purge:
        purge(token)
    else:
        seed(token)
        print(f"\n完成。今天：{datetime.now():%Y-%m-%d %H:%M}，"
              f"演示项目 {len(PROJECTS)} 个。删除：--purge")
    return 0


if __name__ == "__main__":
    sys.exit(main())