#!/usr/bin/env python3
"""验证上传与弱口令检测（默认关闭的两个引擎能力）。"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"


def call(m, p, b=None, tok=None, t=600):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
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
    proj = call("POST", "/projects", {"name": f"上传弱口令验证 {stamp}", "mode": "range",
                                      "scan_intensity": "aggressive"}, tok)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"上传弱口令 {stamp}", "scan_strategy": "quick",
        "engines": ["web-attacks"], "targets": [DVWA],
        "auth": {
            "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
            "options": {"csrf": False, "upload": True, "weak_pass": True},
            "users": [
                {"url": f"{DVWA}/login.php", "user": "gordonb", "pass": ""},
                {"url": f"{DVWA}/login.php", "user": "pablo", "pass": ""},
            ],
        },
    }, tok)
    sid = sc.get("id")
    print(f"✓ 项目 {pid} 任务 {sid}")

    for i in range(120):
        time.sleep(5)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if st.get("status") in ("completed", "failed"):
            print(f"  {st.get('status')} ({i*5}s)")
            break

    fs = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
    raw = fs.get("items") if isinstance(fs, dict) else []
    items = [x for x in (raw or []) if isinstance(x, dict)]
    print(f"\n漏洞 {len(items)} 条")
    for f in items:
        print(f"  [{f.get('severity')}] {f.get('vuln_type')} :: {f.get('title')}")
        if f.get("confidence_reason"):
            print(f"      {f.get('confidence_reason')[:110]}")
    print(f"\n项目 {pid} / 任务 {sid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())