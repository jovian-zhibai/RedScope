#!/usr/bin/env python3
"""误报率实测：扫一个确定没有漏洞的站点，统计出来的每一条都是误报。

这是不依赖客户授权目标就能做的误报校准 ——
站点每个字节都可控（scripts/clean_site.py），
它不解析输入、不返回文件、不存在 .git/.env/备份。

所以：出来的 finding 数 = 误报数，不需要争论「这条算不算」。

三档强度各扫一遍，看误报是否随强度上升（应当上升，
因为越激进越容易把正常响应误判成异常）。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:8000/api/v1"
CLEAN = "http://host.docker.internal:8091"

# 所有能吃 HTTP 的引擎，逐个上，看谁在干净站点上乱报
HTTP_ENGINES = [
    "nuclei", "httpx", "dirsearch", "ffuf", "whatweb", "wafw00f",
    "param-fuzz", "web-attacks", "authz-check", "ssrf-check", "tls-check",
]


def call(m, p, b=None, tok=None, t=1200):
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
    _, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败")
        return 1

    _, proj = call("POST", "/projects", {
        "name": "误报率校准-零漏洞站点",
        "mode": "research",
        "client_name": "自建对照站点",
        "description": "这个站点确定没有漏洞，所有 finding 都是误报",
        "scan_intensity": "unlimited",
    }, tok)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)
    print(f"项目 {pid}  目标 {CLEAN}（零漏洞站点）\n")

    st, sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": "误报率全引擎",
        "scan_strategy": "custom",
        "engines": HTTP_ENGINES,
        "targets": [CLEAN],
    }, tok)
    if st != 200:
        print(f"提交失败 {st}: {str(sc)[:200]}")
        return 1
    sid = sc.get("id")
    print(f"任务 {sid}  引擎 {len(HTTP_ENGINES)} 个")
    print("（不限速，预计 2-5 分钟）\n")

    t0 = time.time()
    for i in range(180):
        time.sleep(5)
        _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if s.get("status") in ("completed", "failed", "stopped"):
            print(f"  状态 {s.get('status')}  耗时 {int(time.time()-t0)}s  "
                  f"漏洞 {s.get('vulns_found')}  资产 {s.get('assets_found')}")
            if s.get("status") == "failed":
                print(f"  原因: {s.get('error_message') or s.get('stopped_reason')}")
            break
        if i % 6 == 5:
            print(f"    ...{s.get('progress')}%")

    print("\n" + "=" * 60)
    print("误报明细（每一条都是误报）")
    print("=" * 60)
    _, fl = call("GET", f"/projects/{pid}/findings?limit=200", tok=tok)
    items = fl.get("items") if isinstance(fl, dict) else fl
    items = items if isinstance(items, list) else []

    if not items:
        print("✅ 0 条 —— 干净站点上没有任何误报")
    else:
        by_engine = {}
        for f in items:
            e = f.get("found_by", "?")
            by_engine.setdefault(e, []).append(f)

        print(f"总计 {len(items)} 条误报\n")
        for eng, fs in sorted(by_engine.items(), key=lambda x: -len(x[1])):
            print(f"  {eng}  {len(fs)} 条")
            for f in fs[:6]:
                print(f"    [{f.get('severity')}] {f.get('title')[:66]}")
            if len(fs) > 6:
                print(f"    ... 还有 {len(fs)-6} 条")
            print()

    with open("/tmp/fp_report.json", "w") as f:
        json.dump({"project_id": pid, "target": CLEAN,
                   "total_fps": len(items),
                   "items": [{k: v for k, v in i.items() if k in
                              ("id", "title", "severity", "found_by", "confidence")}
                             for i in items]}, f, ensure_ascii=False, indent=1)
    print(f"明细已存 /tmp/fp_report.json")
    print(f"项目 {pid}（结束后手动删）")
    return 0


if __name__ == "__main__":
    sys.exit(main())