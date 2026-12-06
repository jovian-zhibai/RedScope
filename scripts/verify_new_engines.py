#!/usr/bin/env python3
"""验证新增的 ssrf-check / tls-check 引擎。"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"


def call(m, p, b=None, tok=None, t=600):
    r = urllib.request.Request(API + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)[:150]}


def run_case(tok, name, engines, target, auth=None):
    stamp = int(time.time())
    st, proj = call("POST", "/projects", {"name": f"{name}-{stamp}", "mode": "range",
                                          "scan_intensity": "unlimited"}, tok)
    pid = proj.get("id")
    if not pid:
        print(f"  建项目失败: {st} {proj}")
        return []
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)
    body = {"task_name": f"{name}-{stamp}", "scan_strategy": "quick",
            "engines": engines, "targets": [target]}
    if auth:
        body["auth"] = auth
    st, sc = call("POST", f"/projects/{pid}/scans", body, tok)
    sid = sc.get("id")
    if not sid:
        print(f"  提交失败: {st} {sc}")
        return []
    for _ in range(60):
        time.sleep(5)
        _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if s.get("status") in ("completed", "failed"):
            print(f"  {s.get('status')} ({s.get('progress')}%)")
            break
    st, fs = call("GET", f"/projects/{pid}/findings?limit=50", tok=tok)
    items = fs.get("items") if isinstance(fs, dict) else fs
    return [x for x in (items or []) if isinstance(x, dict)]


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    _, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录\n")

    print("[1] SSRF 检测（DVWA ssrf 页面）")
    items = run_case(tok, "ssrf验证", ["ssrf-check"], DVWA, {
        "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
        "security": "low",
    })
    for f in items:
        print(f"  [{f.get('severity')}] {f.get('title')}")
        print(f"      {f.get('confidence_reason')}")
    print(f"  合计 {len(items)} 条\n")

    print("[2] TLS 检测（对 https 目标）")
    items2 = run_case(tok, "tls验证", ["tls-check"], "https://host.docker.internal:8443")
    for f in items2:
        print(f"  [{f.get('severity')}] {f.get('title')}")
    print(f"  合计 {len(items2)} 条")
    return 0


if __name__ == "__main__":
    sys.exit(main())