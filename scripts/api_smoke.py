#!/usr/bin/env python3
"""API 全量冒烟测试：逐个端点调用，记录非 2xx 与异常。

原则：
- GET 全测（用真实 ID 替换路径参数）
- 写操作只测「创建后删除」的闭环，不碰已存在数据
- 任何 5xx 都算失败（服务端不该崩）
- 4xx 只在「本应成功」的端点上算失败
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"
API = BASE + "/api/v1"


def call(method, url, body=None, tok=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            ms = int((time.time() - t0) * 1000)
            try:
                return resp.status, json.loads(raw) if raw else {}, ms
            except Exception:
                return resp.status, {"_raw_len": len(raw)}, ms
    except urllib.error.HTTPError as e:
        ms = int((time.time() - t0) * 1000)
        try:
            return e.code, json.loads(e.read() or b"{}"), ms
        except Exception:
            return e.code, {}, ms
    except Exception as e:
        return 0, {"_err": str(e)[:200]}, int((time.time() - t0) * 1000)


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    st, lg, _ = call("POST", f"{API}/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print(f"登录失败 {st} {lg}")
        return 1
    print(f"✓ 登录\n")

    # 收集真实 ID 用于替换路径参数
    ids = {}
    _, projs, _ = call("GET", f"{API}/projects?limit=3", tok=tok)
    items = projs.get("items") if isinstance(projs, dict) else projs
    if items:
        ids["project_id"] = items[0]["id"]
        ids["pid"] = items[0]["id"]
    _, users, _ = call("GET", f"{API}/auth/users", tok=tok)
    uitems = users.get("items") if isinstance(users, dict) else users
    if isinstance(uitems, list) and uitems:
        ids["user_id"] = uitems[0]["id"]
    _, tpls, _ = call("GET", f"{API}/report-templates", tok=tok)
    titems = tpls.get("items") if isinstance(tpls, dict) else tpls
    if isinstance(titems, list) and titems:
        ids["template_id"] = titems[0]["id"]

    # 找一条 finding
    if ids.get("project_id"):
        _, fs, _ = call("GET", f"{API}/projects/{ids['project_id']}/findings?limit=1", tok=tok)
        fitems = fs.get("items") if isinstance(fs, dict) else fs
        if isinstance(fitems, list) and fitems:
            ids["finding_id"] = fitems[0]["id"]

    print(f"用到的真实 ID: {ids}\n")

    # 从 openapi.json 读全部端点
    with urllib.request.urlopen(f"{BASE}/openapi.json", timeout=15) as r:
        spec = json.load(r)

    results = []
    for path, methods in spec["paths"].items():
        if "get" not in methods:
            continue
        # 替换路径参数
        url_path = path
        skip = False
        for m in __import__("re").finditer(r"\{(\w+)\}", path):
            name = m.group(1)
            if name in ids:
                url_path = url_path.replace("{" + name + "}", str(ids[name]))
            else:
                skip = True
                break
        if skip:
            results.append(("SKIP", "GET", path, "-", "缺参数样例", 0))
            continue
        st, body, ms = call("GET", BASE + url_path, tok=tok)
        ok = 200 <= st < 300
        note = ""
        if st == 0:
            note = "连接失败: " + str(body.get("_err", ""))[:80]
        elif st >= 500:
            note = "服务端错误: " + str(body)[:100]
        elif not ok:
            note = "非 2xx: " + str(body)[:80]
        results.append(("OK" if ok else "FAIL", "GET", path, st, note, ms))
        time.sleep(0.05)

    # 输出
    fails = [r for r in results if r[0] == "FAIL"]
    skips = [r for r in results if r[0] == "SKIP"]
    oks = [r for r in results if r[0] == "OK"]

    print(f"GET 端点: 成功 {len(oks)} / 失败 {len(fails)} / 跳过 {len(skips)}\n")
    if fails:
        print("=== 失败明细 ===")
        for tag, m, p, st, note, ms in fails:
            print(f"  [{st}] {p}")
            print(f"        {note}")
        print()
    if skips:
        print("=== 跳过（需手工准备参数）===")
        for tag, m, p, st, note, ms in skips[:10]:
            print(f"  {p}")
        if len(skips) > 10:
            print(f"  ... 还有 {len(skips)-10} 个")

    with open("/tmp/api_smoke.json", "w") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)
    print("\n明细已存 /tmp/api_smoke.json")
    return 0 if not fails else 2


if __name__ == "__main__":
    sys.exit(main())