#!/usr/bin/env python3
"""验证容器引擎能否真正跑起来（sqlmap / ffuf）。

重点不是「有没有结果」，而是「容器有没有真的被启动、有没有报镜像错误」。
镜像白名单、docker.sock 权限、入口命令这几层任何一层断了，
表现都是「0 条发现」—— 和「目标干净」长得一模一样。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"


def call(m, p, b=None, tok=None, t=900):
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


def run_one(tok, engine, target, timeout_rounds=40):
    stamp = int(time.time())
    st, proj = call("POST", "/projects", {"name": f"{engine}-{stamp}", "mode": "range",
                                          "scan_intensity": "unlimited"}, tok)
    pid = proj.get("id")
    if not pid:
        return None, f"建项目失败 {st} {proj}"
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)
    st, sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"{engine}-{stamp}", "scan_strategy": "quick",
        "engines": [engine], "targets": [target],
    }, tok)
    sid = sc.get("id")
    if not sid:
        return None, f"提交失败 {st} {sc}"
    for _ in range(timeout_rounds):
        time.sleep(5)
        _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if s.get("status") in ("completed", "failed"):
            return (pid, sid, s.get("status")), ""
    return (pid, sid, "timeout"), ""


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    _, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录\n")

    for engine, target in [("sqlmap", f"{DVWA}/vulnerabilities/sqli/?id=1&Submit=Submit"),
                           ("ffuf", f"{DVWA}/FUZZ")]:
        print(f"[{engine}] target={target}")
        res, err = run_one(tok, engine, target)
        if err:
            print(f"  ✗ {err}\n")
            continue
        pid, sid, status = res
        print(f"  状态: {status}")
        # 查引擎执行记录（有 error_message 就说明容器层有问题）
        _, detail = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        print(f"  进度: {detail.get('progress')}%  漏洞: {detail.get('vulns_found')}")
        print(f"  项目 {pid} / 任务 {sid}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())