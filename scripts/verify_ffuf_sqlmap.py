#!/usr/bin/env python3
"""复测 ffuf / sqlmap —— 这两个之前是坏的，修完要真跑一次。

之前的状态：
  ffuf   → status=failed，镜像里一个字典都没有
  sqlmap → 400 目标格式非法，sanitizer 把 ? & = 拒了

现在做了三件事，必须端到端验证，不能只看代码：
  1. sanitizer 放开了 URL 合法字符
  2. data/wordlists/common.txt 挂到子容器 /wordlists
  3. 镜像换成 parrotsec/ffuf、parrotsec/sqlmap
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
        return e.code, {"_raw": e.read()[:300].decode("utf-8", "replace")}
    except Exception as e:
        return 0, {"_err": str(e)[:150]}


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    st, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败", lg)
        return 1

    st, proj = call("POST", "/projects", {
        "name": "引擎复测-ffuf-sqlmap",
        # 用 range：这是自建靶场复测，不是客户系统。
        # combat 模式现在强制要求客户名 + 授权期（缺了报告里的授权依据是空的），
        # 靶场模式不强制。
        "mode": "range",
        "client_name": "自测",
        "scan_intensity": "unlimited",
    }, tok)
    pid = proj.get("id")
    print(f"项目 {pid}")

    # 授权
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    for engine, target, note in [
        ("ffuf", DVWA, "目录爆破（要读字典）"),
        ("sqlmap", f"{DVWA}/vulnerabilities/sqli/?id=1&Submit=Submit", "SQL 注入（URL 带 ? & =）"),
    ]:
        print(f"\n=== {engine} — {note} ===")
        st, sc = call("POST", f"/projects/{pid}/scans", {
            "task_name": f"{engine} 复测",
            "scan_strategy": "custom",
            "engines": [engine],
            "targets": [target],
            "auth": {"login": {"url": f"{DVWA}/login.php", "user": "admin",
                               "pass": "1", "security": "low"}, "security": "low"},
        }, tok)
        if st != 200:
            print(f"  提交失败 [{st}] {str(sc)[:200]}")
            continue
        sid = sc.get("id")
        print(f"  任务 {sid}")

        for i in range(120):
            time.sleep(5)
            _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
            if s.get("status") in ("completed", "failed"):
                print(f"  状态: {s.get('status')}  漏洞: {s.get('vulns_found')}  "
                      f"资产: {s.get('assets_found')}")
                if s.get("status") == "failed":
                    print(f"  原因: {s.get('error_message') or s.get('stopped_reason')}")
                break
            if i % 6 == 5:
                print(f"    ...{s.get('progress')}%")

        # 查这个引擎的产出
        _, fs = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
        items = fs.get("items") if isinstance(fs, dict) else fs
        items = items if isinstance(items, list) else []
        mine = [f for f in items if f.get("found_by") == engine]
        print(f"  该引擎入库: {len(mine)} 条")
        for f in mine[:5]:
            print(f"    [{f.get('severity')}] {f.get('title')[:70]}")
        if not mine:
            print("    ⚠️  0 条 —— 去 output 目录看引擎 stderr")

    # 引擎执行记录
    print("\n=== engine_runs 状态 ===")
    _, s2 = call("GET", f"/projects/{pid}/scans?limit=10", tok=tok)
    scans = s2.get("items") if isinstance(s2, dict) else s2
    print(f"  共 {len(scans or [])} 个任务")
    return 0


if __name__ == "__main__":
    sys.exit(main())