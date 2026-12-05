#!/usr/bin/env python3
"""批量实测扫描引擎：每个引擎单独建项目、建任务、等结果。

用法: python3 scripts/test_engines.py [engine1 engine2 ...]
不传参数则跑默认这组。
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
TARGET = "http://192.168.31.224:8088"
TOKEN = None

# engine -> (target, mode)
CASES = {
    "nmap":     ("192.168.31.224", "range"),
    "httpx":    (TARGET, "range"),
    "nuclei":   (TARGET, "range"),
    "dirsearch": (TARGET, "range"),
    "wafw00f":  (TARGET, "range"),
    "whatweb":  (TARGET, "range"),
    "fscan":    ("192.168.31.224", "range"),
    "subfinder": ("example.com", "domain"),
}


def call(m, p, b=None, tok=None):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    t = tok or TOKEN
    if t:
        r.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
    except Exception as e:
        return 0, {"_err": str(e)}


def login():
    global TOKEN
    # 复用 test_all.sh 统一登录的 token：每个脚本各登一次会撞上
    # auth 限流（5 次/60 秒），后面的脚本全部拿不到 token。
    import os as _os
    _shared = _os.environ.get("RS_TEST_TOKEN")
    if _shared:
        TOKEN = _shared
        return
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    txt = open(os.path.join(here, "data", "init-password"), encoding="utf-8").read()
    m = re.search(r"密码:\s*(\S+)", txt)
    if not m:
        raise SystemExit("读不出管理员密码")
    c, b = call("POST", "/auth/login", {"username": "admin", "password": m.group(1)}, tok="")
    TOKEN = b["access_token"]


def run_one(engine):
    target, mode = CASES.get(engine, (TARGET, "range"))
    _, proj = call("POST", "/projects", {"name": f"引擎测试 {engine} {int(time.time())}", "mode": mode})
    if "id" not in proj:
        return {"engine": engine, "status": "SETUP_FAIL", "detail": str(proj)[:120]}
    pid = proj["id"]

    # 实战模式下没有白名单会被正确地拦下来（"部分目标不在授权范围内"），
    # 这不是 bug 而是安全设计 —— 测试前先补一条 include 规则。
    if mode == "domain":
        call("POST", f"/projects/{pid}/scope", {
            "rule_type": "include", "target_type": "domain",
            "target_value": target, "description": "测试授权",
        })
    else:
        call("POST", f"/projects/{pid}/scope", {
            "rule_type": "include", "target_type": "ip",
            "target_value": target.replace("http://", "").split(":")[0], "description": "测试授权",
        })

    code, scan = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"{engine} 实测", "scan_strategy": "quick",
        "engines": [engine], "targets": [target],
    })
    if code != 200 or "id" not in scan:
        return {"engine": engine, "status": "TASK_FAIL", "detail": str(scan)[:150]}
    sid = scan["id"]

    st = {}
    for _ in range(40):          # 最多 ~13 分钟
        time.sleep(20)
        _, st = call("GET", f"/projects/{pid}/scans/{sid}")
        if st.get("status") in ("completed", "failed"):
            break

    _, ast = call("GET", f"/projects/{pid}/assets")
    _, fnd = call("GET", f"/projects/{pid}/findings")
    runs = [r for r in (st.get("engine_runs") or []) if r]
    first = runs[0] if runs else {}
    return {
        "engine": engine,
        "status": st.get("status"),
        "assets": len(ast.get("items") or []),
        "findings": len(fnd.get("items") or []),
        "engine_status": first.get("status"),
        "error": (first.get("error_message") or "")[:160],
    }


def main(argv):
    login()
    engines = argv or ["dirsearch", "wafw00f", "whatweb", "fscan"]
    results = []
    for e in engines:
        print(f"--- {e} ---", flush=True)
        r = run_one(e)
        results.append(r)
        print(f"  status={r.get('status')} engine={r.get('engine_status')} "
              f"资产={r.get('assets')} 漏洞={r.get('findings')}", flush=True)
        if r.get("error"):
            print(f"  err: {r['error'][:140]}", flush=True)

    print("\n" + "=" * 50)
    ok = [r for r in results if r.get("status") == "completed"]
    print(f"完成 {len(ok)}/{len(results)}")
    for r in results:
        mark = "OK  " if r.get("status") == "completed" else "FAIL"
        print(f"  [{mark}] {r['engine']:10s} 资产={r.get('assets', '-')} 漏洞={r.get('findings', '-')}")
    return 0 if len(ok) == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
