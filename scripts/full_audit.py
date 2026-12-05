#!/usr/bin/env python3
"""全量端点审计：遍历 openapi.json 里所有 GET，逐个打，记录非 2xx。

目的不是断言业务正确，而是把「点一下就 500」的坑一次性照出来。
写接口和删除接口单独处理，不在这个脚本里碰。

用法：
    python3 scripts/full_audit.py
    python3 scripts/full_audit.py --include-writes   # 连 POST/PUT 一起试（会有副作用）
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("RS_BASE", "http://127.0.0.1:8000")
TOKEN = None
CTX = {}  # 路径参数的实际值


def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=45) as resp:
            return resp.status, resp.read()[:400]
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:400]
    except Exception as e:
        return 0, str(e).encode()[:200]


def read_admin_password():
    pwd = os.environ.get("RS_ADMIN_PASSWORD")
    if pwd:
        return pwd
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for p in (os.path.join(here, "data", "init-password"), "/app/data/init-password"):
        if os.path.exists(p):
            txt = open(p, encoding="utf-8", errors="replace").read()
            m = re.search(r"密码:\s*(\S+)", txt)
            if m:
                return m.group(1)
    return ""


def seed():
    """建一套最小依赖资源，让带路径参数的接口有东西可查。"""
    global TOKEN
    pwd = read_admin_password()
    code, body = call("POST", "/api/v1/auth/login", {"username": "admin", "password": pwd})
    if code != 200:
        print(f"登录失败 HTTP {code}: {body[:200]}")
        return False
    TOKEN = json.loads(body)["access_token"]
    print(f"登录成功，token {len(TOKEN)} 字符")

    code, body = call("POST", "/api/v1/projects", {
        "name": f"审计项目 {int(time.time())}", "mode": "range", "description": "full_audit",
    }, TOKEN)
    if code != 200:
        print(f"建项目失败 HTTP {code}: {body[:200]}")
        return False
    pid = json.loads(body)["id"]
    CTX["project_id"] = pid
    print(f"项目 id={pid}")

    code, body = call("POST", f"/api/v1/projects/{pid}/assets", {
        "host": "10.0.0.5", "port": 80, "importance": "high",
    }, TOKEN)
    if code == 200:
        CTX["asset_id"] = json.loads(body).get("id")
        print(f"资产 id={CTX['asset_id']}")

    code, body = call("POST", f"/api/v1/projects/{pid}/findings", {
        "title": "审计用漏洞", "vuln_type": "sqli", "severity": "high",
        "description": "d", "solution": "s",
    }, TOKEN)
    if code == 200:
        CTX["finding_id"] = json.loads(body).get("id")
        print(f"漏洞 id={CTX['finding_id']}")

    code, body = call("POST", f"/api/v1/projects/{pid}/scope", {
        "rule_type": "allow", "value": "10.0.0.0/24", "note": "audit",
    }, TOKEN)
    if code == 200:
        CTX["rule_id"] = json.loads(body).get("id")

    code, body = call("POST", f"/api/v1/projects/{pid}/sessions", {
        "title": "审计 Session", "mode": "range",
    }, TOKEN)
    if code == 200:
        CTX["session_id"] = json.loads(body).get("id")

    return True


FALLBACKS = {
    "project_id": 1, "asset_id": 1, "finding_id": 1, "rule_id": 1,
    "screenshot_id": 1, "scan_id": 1, "job_id": 1, "session_id": 1,
    "report_id": 1, "payload_id": 1, "checklist_id": 1, "node_id": 1,
    "recording_id": 1, "template_id": 1, "credential_id": 1, "host_id": 1,
    "playbook_id": 1, "knowledge_id": 1, "user_id": 1, "finding_index": 0,
    "item_id": "L-AUTH-01", "baseline_key": "linux_dengbao3", "token": "x",
}


def build_path(path, params):
    out = path
    for p in re.findall(r"\{(\w+)\}", path):
        val = CTX.get(p) or FALLBACKS.get(p, 1)
        out = out.replace("{" + p + "}", str(val))
    return out


def main():
    include_writes = "--include-writes" in sys.argv
    if not seed():
        return 1

    spec = json.loads(urllib.request.urlopen(BASE + "/openapi.json", timeout=20).read())
    paths = spec["paths"]
    methods_to_try = {"get"} | ({"post", "put", "patch"} if include_writes else set())

    results = []
    for path, ops in sorted(paths.items()):
        for m, op in ops.items():
            if m not in methods_to_try:
                continue
            # 跳过会破坏数据的
            if any(k in path for k in ("/download", "/export", "/emergency-stop", "/stop",
                                        "/fetch-nvd", "/fetch-cnvd", "/change-password")):
                continue
            url = build_path(path, op.get("parameters", []))
            body = {} if m in ("post", "put", "patch") else None
            code, payload = call(m.upper(), url, body, token=TOKEN)
            results.append({
                "method": m.upper(), "path": url, "status": code,
                "tag": (op.get("tags") or ["未分类"])[0],
                "body": payload.decode("utf-8", "replace")[:150],
            })

    ok = [r for r in results if 200 <= r["status"] < 300]
    bad = [r for r in results if not (200 <= r["status"] < 300)]

    print(f"\n{'='*70}")
    print(f"共 {len(results)} 个端点：{len(ok)} 通过，{len(bad)} 有问题\n")

    by_status = {}
    for r in bad:
        by_status.setdefault(r["status"], []).append(r)

    for st in sorted(by_status):
        items = by_status[st]
        print(f"--- HTTP {st}（{len(items)} 个）---")
        for r in items:
            print(f"  {r['method']:6} {r['path']}")
            print(f"         {r['body'][:120]}")
        print()

    json.dump(results, open("/tmp/full_audit.json", "w"), ensure_ascii=False, indent=2)
    print("完整结果: /tmp/full_audit.json")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
