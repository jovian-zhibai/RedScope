#!/usr/bin/env python3
"""验证进度条是否真的在动。"""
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
        return {"_code": e.code}
    except Exception as e:
        return {"_err": str(e)}


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    tok = call("POST", "/auth/login", {"username": "admin", "password": pw}).get("access_token")
    if not tok:
        print("登录失败")
        return 1

    stamp = int(time.time())
    proj = call("POST", "/projects", {"name": f"进度验证 {stamp}", "mode": "range",
                                      "scan_intensity": "unlimited"}, tok)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"进度验证 {stamp}", "scan_strategy": "quick",
        "engines": ["param-fuzz"], "targets": [DVWA],
        "auth": {"login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1",
                           "security": "low"}},
    }, tok)
    sid = sc.get("id")
    print(f"项目 {pid} 任务 {sid}")

    seen = []
    for i in range(150):
        time.sleep(5)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        p = st.get("progress")
        s = st.get("status")
        if not seen or seen[-1] != p:
            seen.append(p)
            print(f"  {i*5:3d}s  progress={p:>3}  status={s}")
        if s in ("completed", "failed"):
            break

    print(f"\n进度值序列: {seen}")
    moving = len(set(x for x in seen if isinstance(x, int))) > 2
    print("进度是否真的在动:", "✓ 是" if moving else "✗ 否（仍卡住）")
    return 0 if moving else 2


if __name__ == "__main__":
    sys.exit(main())