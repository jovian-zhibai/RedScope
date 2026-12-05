#!/usr/bin/env python3
"""验证扫描任务的成功/失败判定是否诚实。

两个场景：
1. runner 正常 → 任务 completed，且真的产出资产
2. runner 停掉 → 任务必须 failed（此前会被标成 completed 的假成功）
"""
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
TOKEN = None


def call(m, p, b=None, tok=None):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(r, timeout=90) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def login():
    global TOKEN
    pwd = os.environ.get("RS_ADMIN_PASSWORD")
    if not pwd:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        txt = open(os.path.join(here, "data", "init-password"), encoding="utf-8").read()
        m = re.search(r"密码:\s*(\S+)", txt)
        if not m:
            raise SystemExit(f"读不出管理员密码：{here}/data/init-password")
        pwd = m.group(1)
    _, b = call("POST", "/auth/login", {"username": "admin", "password": pwd})
    TOKEN = b["access_token"]


def run_scan(label):
    _, proj = call("POST", "/projects", {"name": f"{label} {int(time.time())}", "mode": "range"}, TOKEN)
    pid = proj["id"]
    code, scan = call("POST", f"/projects/{pid}/scans", {
        "task_name": label, "scan_strategy": "quick",
        "engines": ["nmap"], "targets": ["192.168.31.224"],
    }, TOKEN)
    if code != 200:
        return None, 0, f"建任务失败 HTTP {code}"
    sid = scan["id"]
    status = None
    st = {}
    for _ in range(40):
        time.sleep(4)
        _, st = call("GET", f"/projects/{pid}/scans/{sid}", tok=TOKEN)
        status = st.get("status")
        if status in ("completed", "failed"):
            break
    _, assets = call("GET", f"/projects/{pid}/assets", tok=TOKEN)
    items = assets.get("items") or []
    runs = [r for r in (st.get("engine_runs") or []) if r]
    first = runs[0] if runs else {}
    return status, len(items), (first.get("error_message") or "")[:80]


def main():
    login()
    print("=== 场景 1：runner 正常 ===")
    st, n, err = run_scan("正常扫描")
    ok1 = st == "completed" and n > 0
    print(f"  status={st} 资产={n} {err}")
    print(f"  {'PASS' if ok1 else 'FAIL'}：正常扫描应 completed 且产出资产")

    print("\n=== 场景 2：停掉 runner，任务必须 failed ===")
    subprocess.run(["docker", "stop", "redscope-scan-runner-1"], capture_output=True)
    time.sleep(3)
    st, n, err = run_scan("runner 已停")
    ok2 = st == "failed"
    print(f"  status={st} 资产={n} err={err}")
    print(f"  {'PASS' if ok2 else 'FAIL'}：runner 不可达必须 failed（此前会假成功）")

    subprocess.run(["docker", "start", "redscope-scan-runner-1"], capture_output=True)
    time.sleep(8)

    print(f"\n{'='*46}\n{'全部通过' if ok1 and ok2 else '有失败项'}")
    return 0 if (ok1 and ok2) else 1


if __name__ == "__main__":
    raise SystemExit(main())
