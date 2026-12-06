#!/usr/bin/env python3
"""最后验收：跑两个靶场，看整体表现。

1) Pikachu（.248:8081）—— 验证 .git 聚合、whatweb 解析器
2) DVWA（host.docker.internal:8082）—— 验证 param-fuzz + 认证 + 越权
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"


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
            return {"_code": e.code, "_body": json.loads(e.read() or b"{}")}
        except Exception:
            return {"_code": e.code}
    except Exception as e:
        return {"_err": str(e)}


def run_case(tok, name, target, engines, auth=None):
    stamp = int(time.time())
    proj = call("POST", "/projects", {"name": f"{name} {stamp}", "mode": "range"}, tok)
    pid = proj.get("id")
    if not pid:
        print("  建项目失败:", proj)
        return None
    host = target.split("//")[-1].split("/")[0].split(":")[0]
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": host}, tok)

    body = {"task_name": f"{name} {stamp}", "scan_strategy": "deep",
            "engines": engines, "targets": [target]}
    if auth:
        body["auth"] = auth
    sc = call("POST", f"/projects/{pid}/scans", body, tok)
    sid = sc.get("id")
    if not sid:
        print("  提交失败:", sc)
        return None

    for i in range(150):
        time.sleep(10)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if st.get("status") in ("completed", "failed"):
            break
    st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
    fs = call("GET", f"/projects/{pid}/findings?limit=200", tok=tok)
    raw = fs.get("items") if isinstance(fs, dict) else []
    items = [x for x in (raw or []) if isinstance(x, dict)]
    return {"pid": pid, "sid": sid, "status": st.get("status"), "items": items}


def summarize(tag, res):
    if not res:
        print(f"\n{tag}: 失败")
        return
    items = res["items"]
    print(f"\n{tag}")
    print(f"  状态 {res['status']}  漏洞 {len(items)} 条")
    from collections import Counter
    by_engine = Counter(x.get("found_by") for x in items)
    by_sev = Counter(x.get("severity") for x in items)
    by_conf = Counter(x.get("confidence") for x in items)
    print(f"  按引擎: {dict(by_engine)}")
    print(f"  按等级: {dict(by_sev)}")
    print(f"  按置信度: {dict(by_conf)}")

    git_items = [x for x in items if ".git" in (x.get("title") or "") or "版本库" in (x.get("title") or "")]
    if git_items:
        print(f"  .git 相关: {len(git_items)} 条")
        for g in git_items[:3]:
            print(f"    {g.get('severity')} {g.get('title')[:70]}")

    print("  漏洞明细:")
    for x in items[:15]:
        print(f"    [{x.get('severity'):<8}] {x.get('confidence'):<6} {str(x.get('found_by')):<10} {(x.get('title') or '')[:48]}")


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    tok = call("POST", "/auth/login", {"username": "admin", "password": pw}).get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录")

    print("\n[1] Pikachu 全引擎（验证 .git 聚合 + whatweb）")
    r1 = run_case(tok, "Pikachu 全引擎", "http://192.168.31.248:8081",
                  ["httpx", "whatweb", "wafw00f", "dirsearch", "nuclei"])
    summarize("Pikachu 结果", r1)

    print("\n[2] DVWA 全引擎（验证 param-fuzz + 认证）")
    r2 = run_case(tok, "DVWA 全引擎", "http://host.docker.internal:8082",
                  ["httpx", "whatweb", "dirsearch", "nuclei", "param-fuzz"],
                  auth={"login": {"url": "http://host.docker.internal:8082/login.php",
                                  "user": "admin", "pass": "1", "security": "low"}})
    summarize("DVWA 结果", r2)
    return 0


if __name__ == "__main__":
    sys.exit(main())