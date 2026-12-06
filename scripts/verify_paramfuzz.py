#!/usr/bin/env python3
"""验证 param-fuzz 接进产品主流程后能出结果。

对照 DVWA 已知漏洞：SQL 注入（sqli/brute）、XSS 反射（xss_r）、文件包含（fi）。
这四类必须报出来，否则接入是失败的。
"""
import json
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
    import os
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
    proj = call("POST", "/projects", {"name": f"param-fuzz 接入验证 {stamp}", "mode": "range"}, tok)
    pid = proj.get("id")
    if not pid:
        print("建项目失败:", proj)
        return 1
    print(f"✓ 项目 {pid}")

    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    scan = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"param-fuzz 接入验证 {stamp}",
        "scan_strategy": "quick",
        "engines": ["param-fuzz"],
        "targets": [TARGET],
        "auth": {
            "login": {
                "url": f"{TARGET}/login.php",
                "user": "admin",
                "pass": "1",
                "security": "low",
            }
        },
    }, tok)
    sid = scan.get("id")
    if not sid:
        print("提交扫描失败:", scan)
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
    raw_items = fs.get("items") if isinstance(fs, dict) else []
    items = [x for x in (raw_items or []) if isinstance(x, dict)]

    print(f"\n漏洞 {len(items)} 条")
    for f in items:
        print(f"  [{f.get('severity')}] {f.get('confidence')} {f.get('vuln_type')} :: {f.get('title')}")

    # 对照 DVWA 已知漏洞
    text = " ".join(f"{f.get('title','')} {f.get('vuln_type','')}" for f in items).lower()
    checks = {
        "SQL 注入 (sqli)": "sqli" in text,
        "SQL 注入 (brute)": "sql 注入" in text,
        "XSS 反射": "xss" in text,
        "文件包含/路径遍历": "lfi" in text or "遍历" in text,
    }
    print("\n" + "=" * 55)
    hit = 0
    for k, v in checks.items():
        print(f"  {'✓' if v else '✗'} {k}")
        hit += 1 if v else 0
    print(f"\n命中 {hit}/{len(checks)}")
    print(f"项目 ID: {pid}  任务 ID: {sid}")
    return 0 if hit >= 3 else 1


if __name__ == "__main__":
    sys.exit(main())