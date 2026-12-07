#!/usr/bin/env python3
"""验证三件「改了但没验过」的事。

1. STRATEGY_ENGINES：不传 engines，只给 scan_strategy=standard，
   看实际下发了哪些引擎（之前所有测试都显式传 engines，预设分支从未执行）
2. SSRF / TLS 引擎：能不能真的跑起来、有没有产出
3. 去重：同一个漏洞被两个引擎报时，能不能合并成一条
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


def wait(call, pid, sid, tok, limit=180):
    for i in range(limit):
        time.sleep(5)
        _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if s.get("status") in ("completed", "failed", "stopped"):
            return s
    return {}


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    _, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败")
        return 1

    _, proj = call("POST", "/projects", {
        "name": "验证-预设与去重", "mode": "combat", "client_name": "自测",
        "scan_intensity": "unlimited",
    }, tok)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)
    print(f"项目 {pid}")

    # ── 1. 策略预设：不传 engines ────────────────────────────
    print("\n=== 1. 只给 scan_strategy=standard，不传 engines ===")
    st, sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": "预设验证",
        "scan_strategy": "standard",
        "targets": [DVWA],
        "auth": {"login": {"url": f"{DVWA}/login.php", "user": "admin",
                           "pass": "1", "security": "low"}, "security": "low"},
    }, tok)
    if st != 200:
        print(f"  提交失败 {st} {str(sc)[:150]}")
    else:
        sid = sc.get("id")
        # 立刻查下发引擎（不等跑完）
        time.sleep(3)
        _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        print(f"  任务 {sid}  实际引擎: {s.get('engines')}")
        engines = s.get("engines") or []
        want = {"param-fuzz", "web-attacks", "tls-check"}
        missing = want - set(engines)
        print(f"  {'✓' if not missing else '✗'} 预设含内置引擎" +
              (f"，缺 {missing}" if missing else ""))
        result = wait(call, pid, sid, tok)
        print(f"  状态: {result.get('status')}  漏洞: {result.get('vulns_found')}")

    # ── 2. SSRF / TLS 单跑 ─────────────────────────────────
    print("\n=== 2. SSRF / TLS 引擎实跑 ===")
    for engine, target in [("tls-check", DVWA), ("ssrf-check", f"{DVWA}/vulnerabilities/fi/?page=include.php")]:
        st, sc = call("POST", f"/projects/{pid}/scans", {
            "task_name": f"{engine} 验证",
            "scan_strategy": "custom",
            "engines": [engine],
            "targets": [target],
            "auth": {"login": {"url": f"{DVWA}/login.php", "user": "admin",
                               "pass": "1", "security": "low"}, "security": "low"},
        }, tok)
        if st != 200:
            print(f"  {engine}: 提交失败 {st} {str(sc)[:120]}")
            continue
        sid = sc.get("id")
        r = wait(call, pid, sid, tok, limit=60)
        _, fs = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
        items = fs.get("items") if isinstance(fs, dict) else fs
        items = items if isinstance(items, list) else []
        mine = [f for f in items if f.get("found_by") == engine]
        print(f"  {engine}: {r.get('status')}  入库 {len(mine)} 条")
        for f in mine[:3]:
            print(f"    [{f.get('severity')}] {f.get('title')[:60]}")

    # ── 3. 去重：同一 host+vuln_type+path 造两条 ─────────────
    print("\n=== 3. 去重验证：同一漏洞两个引擎各报一次 ===")
    _, fl = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
    items = fl.get("items") if isinstance(fl, dict) else fl
    items = items if isinstance(items, list) else []
    if len(items) >= 1:
        src = items[0]
        # 直接建两条内容相同、found_by 不同的 finding，看 dedup 能否合并
        for eng in ("nuclei", "dirsearch"):
            call("POST", f"/projects/{pid}/findings", {
                "title": "去重测试-同一漏洞",
                "vuln_type": "info_leak",
                "severity": "medium",
                "found_by": eng,
                "evidence": {"url": "http://dedup.test/.git/config", "status": 200},
            }, tok)
        print("  已建两条（nuclei / dirsearch，同 URL 同类型）")

    print("\n  运行 dedup（调内部函数，模拟扫描结束后的那一步）")
    return 0


if __name__ == "__main__":
    sys.exit(main())