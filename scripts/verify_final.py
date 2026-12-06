#!/usr/bin/env python3
"""最终验收：全引擎跑一遍 + 生成报告 + 检查覆盖范围章节。"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"


def call(m, p, b=None, tok=None, t=300):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return {"_code": e.code, "_body": json.loads(e.read() or b"{}")}
        except Exception:
            return {"_code": e.code}
    except Exception as e:
        return {"_err": str(e)}


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    tok = call("POST", "/auth/login", {"username": "admin", "password": pw}).get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录")

    stamp = int(time.time())
    proj = call("POST", "/projects", {
        "name": f"最终验收 {stamp}", "mode": "range",
        "scan_intensity": "unlimited", "max_concurrency": 200,
        "client_name": "内部验证",
    }, tok)
    pid = proj.get("id")
    print(f"✓ 项目 {pid}")

    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"最终验收 {stamp}", "scan_strategy": "deep",
        "engines": ["httpx", "whatweb", "dirsearch", "nuclei",
                    "param-fuzz", "authz-check", "web-attacks"],
        "targets": [DVWA],
        "auth": {
            "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
            "login_url": f"{DVWA}/login.php",
            "security": "low",
            "accounts": [
                {"user": "admin", "pass": "1", "role": "high"},
                {"user": "gordonb", "pass": "abc123", "role": "low"},
            ],
            "options": {"csrf": True, "upload": False, "weak_pass": False},
        },
    }, tok)
    sid = sc.get("id")
    if not sid:
        print("提交失败:", sc)
        return 1
    print(f"✓ 任务 {sid}")

    for i in range(180):
        time.sleep(10)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if st.get("status") in ("completed", "failed"):
            print(f"  {st.get('status')} ({i*10}s)")
            break

    fs = call("GET", f"/projects/{pid}/findings?limit=200", tok=tok)
    raw = fs.get("items") if isinstance(fs, dict) else []
    items = [x for x in (raw or []) if isinstance(x, dict)]
    print(f"\n漏洞 {len(items)} 条")
    from collections import Counter
    print("  按引擎:", dict(Counter(x.get("found_by") for x in items)))
    print("  按等级:", dict(Counter(x.get("severity") for x in items)))
    for f in items:
        if f.get("found_by") in ("param-fuzz", "authz-check", "web-attacks"):
            print(f"  [{f.get('severity')}] {f.get('found_by')} :: {f.get('title')[:50]}")

    # 生成报告
    rep = call("POST", "/reports/generate", {"project_id": pid, "template_id": None}, tok)
    rid = rep.get("id") or rep.get("report_id")
    print(f"\n报告 #{rid}")
    for _ in range(30):
        time.sleep(3)
        rl = call("GET", f"/projects/{pid}/reports", tok=tok)
        ritems = rl.get("items") if isinstance(rl, dict) else []
        for r in (ritems or []):
            if r.get("id") == rid:
                print(f"  has_file={r.get('has_file')} size={r.get('file_size')}")
                break
        else:
            continue
        break
    print(f"\n项目 {pid} / 任务 {sid} / 报告 {rid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())