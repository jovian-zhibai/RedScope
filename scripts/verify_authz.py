#!/usr/bin/env python3
"""验证 authz-check 接进产品后能否检出越权。

DVWA 有 authbypass 模块（演示「低权限用户能访问管理员接口」），
正好用来验证。两个账号：
  admin  / 1        （高权限）
  gordonb / abc123  （普通用户）
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
TARGET = "http://host.docker.internal:8082"


def call(m, p, b=None, tok=None, t=300) -> dict:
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
    if not pw:
        print("缺 ADMIN_PWD")
        return 1

    tok = call("POST", "/auth/login", {"username": "admin", "password": pw}).get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录")

    stamp = int(time.time())
    proj = call("POST", "/projects", {"name": f"越权检测验证 {stamp}", "mode": "range"}, tok)
    pid = proj.get("id")
    print(f"✓ 项目 {pid}")

    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    scan = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"authz-check {stamp}",
        "scan_strategy": "quick",
        "engines": ["authz-check"],
        "targets": [TARGET],
        "auth": {
            "login_url": f"{TARGET}/login.php",
            "security": "low",
            "accounts": [
                {"user": "admin", "pass": "1", "role": "high"},
                {"user": "gordonb", "pass": "abc123", "role": "low"},
            ],
        },
    }, tok)
    sid = scan.get("id")
    if not sid:
        print("提交失败:", scan)
        return 1
    print(f"✓ 任务 {sid}")

    print("\n等待完成...")
    for i in range(120):
        time.sleep(10)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        status = st.get("status", "")
        if status in ("completed", "failed"):
            print(f"  {status} ({i*10}s)")
            break
        if i % 3 == 0:
            print(f"  {i*10}s {st.get('progress')}")

    fs = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
    raw = fs.get("items") if isinstance(fs, dict) else []
    items = [x for x in (raw or []) if isinstance(x, dict)]

    print(f"\n漏洞 {len(items)} 条")
    for f in items:
        print(f"  [{f.get('severity')}] {f.get('confidence')} {f.get('vuln_type')} :: {f.get('title')}")
        print(f"      {f.get('confidence_reason')}")
    print(f"\n项目 {pid} / 任务 {sid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())