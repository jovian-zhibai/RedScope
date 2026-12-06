#!/usr/bin/env python3
"""验证第二批：越权（修正后）+ web-attacks（CSRF/上传/弱口令）。"""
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
            return {"_code": e.code}
        except Exception:
            return {"_code": e.code}
    except Exception as e:
        return {"_err": str(e)}


def run_case(tok, name, engines, auth):
    stamp = int(time.time())
    proj = call("POST", "/projects", {"name": f"{name} {stamp}", "mode": "range"}, tok)
    pid = proj.get("id")
    if not pid:
        print("  建项目失败", proj)
        return []
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)
    sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"{name} {stamp}", "scan_strategy": "quick",
        "engines": engines, "targets": [DVWA], "auth": auth,
    }, tok)
    sid = sc.get("id")
    if not sid:
        print("  提交失败", sc)
        return []
    for _ in range(120):
        time.sleep(10)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if st.get("status") in ("completed", "failed"):
            break
    fs = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
    raw = fs.get("items") if isinstance(fs, dict) else []
    return [x for x in (raw or []) if isinstance(x, dict)]


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    tok = call("POST", "/auth/login", {"username": "admin", "password": pw}).get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录\n")

    print("[1] 越权检测（low 档，期望 1-2 条真阳性）")
    items = run_case(tok, "越权修正验证", ["authz-check"], {
        "login_url": f"{DVWA}/login.php",
        "security": "low",
        "accounts": [
            {"user": "admin", "pass": "1", "role": "high"},
            {"user": "gordonb", "pass": "abc123", "role": "low"},
        ],
    })
    for f in items:
        print(f"  [{f.get('severity')}] {f.get('title')}")
        print(f"      {f.get('confidence_reason')}")
    print(f"  合计 {len(items)} 条\n")

    print("[2] CSRF 检测")
    items2 = run_case(tok, "CSRF 检测", ["web-attacks"], {
        "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
        "options": {"csrf": True, "upload": False, "weak_pass": False},
    })
    for f in items2:
        print(f"  [{f.get('severity')}] {f.get('title')}")
    print(f"  合计 {len(items2)} 条")
    return 0


if __name__ == "__main__":
    sys.exit(main())