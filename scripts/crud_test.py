#!/usr/bin/env python3
"""写操作闭环测试：每个资源都走 创建 → 读取 → 更新 → 删除。

为什么必须测写：GET 只是读数据库，坏了顶多字段缺失；
写操作涉及事务、外键、校验、权限，是最容易出问题的地方，
而且客户第一次用就是在建项目、跑扫描。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:8000/api/v1"
results = []


def call(method, path, body=None, tok=None, timeout=60):
    url = path if path.startswith("http") else API + path
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)[:150]}


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(f"  {'✓' if cond else '✗'} {name}" + (f"  ← {detail}" if not cond and detail else ""))


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    st, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败", st, lg)
        return 1
    print("✓ 登录\n")

    stamp = int(time.time())

    # ── 1. 项目 CRUD ──
    print("[项目]")
    st, proj = call("POST", "/projects", {"name": f"CRUD测试-{stamp}", "mode": "range"}, tok)
    pid = proj.get("id") if isinstance(proj, dict) else None
    check("创建项目", st == 200 and pid, f"{st} {proj}"[:120])
    if pid:
        st, d = call("GET", f"/projects/{pid}", tok=tok)
        check("读取项目", st == 200 and d.get("name") == f"CRUD测试-{stamp}", f"{st}")
        st, u = call("PUT", f"/projects/{pid}", {"description": "更新测试"}, tok)
        check("更新项目", st == 200, f"{st} {u}"[:100])
        st, _ = call("GET", f"/projects/{pid}", tok=tok)
        _, d2 = call("GET", f"/projects/{pid}", tok=tok)
        check("更新生效", d2.get("description") == "更新测试", f"实际={d2.get('description')}")

        # 范围规则
        st, sc = call("POST", f"/projects/{pid}/scope",
                      {"rule_type": "include", "target_type": "ip", "target_value": "10.0.0.0/24"}, tok)
        check("添加范围规则", st == 200, f"{st} {sc}"[:100])
        st, scl = call("GET", f"/projects/{pid}/scope", tok=tok)
        items = scl.get("items") if isinstance(scl, dict) else scl
        check("读取范围规则", st == 200 and isinstance(items, list) and len(items) > 0, f"{st}")

    # ── 2. 漏洞 & 复测 ──
    print("\n[漏洞]")
    if pid:
        st, f = call("POST", f"/projects/{pid}/findings", {
            "title": f"测试漏洞-{stamp}", "severity": "high",
            "vuln_type": "sqli", "description": "CRUD 测试",
            "host": "http://test.local",
        }, tok)
        fid = f.get("id") if isinstance(f, dict) else None
        check("创建漏洞", st in (200, 201) and fid, f"{st} {f}"[:120])
        if fid:
            st, ff = call("GET", f"/projects/{pid}/findings/{fid}", tok=tok)
            check("读取漏洞", st == 200, f"{st}")
            st, _ = call("PUT", f"/projects/{pid}/findings/{fid}",
                         {"severity": "critical", "fix_status": "fixing"}, tok)
            check("更新漏洞", st == 200, f"{st}")
            st, _ = call("PUT", f"/projects/{pid}/findings/{fid}",
                         {"severity": "invalid_level"}, tok)
            check("拒绝非法 severity（应 400/422）", st in (400, 422), f"实际 {st}")

            st, rt = call("POST", f"/projects/{pid}/findings/{fid}/retest",
                          {"result": "fixed", "note": "CRUD 测试"}, tok)
            check("记录复测", st == 200 and rt.get("retest_result") == "fixed", f"{st} {rt}"[:100])
            st, rt2 = call("POST", f"/projects/{pid}/findings/{fid}/retest",
                           {"result": "无效值"}, tok)
            check("拒绝非法复测结论", st in (400, 422), f"实际 {st}")

            st, _ = call("DELETE", f"/projects/{pid}/findings/{fid}", tok=tok)
            check("删除漏洞", st in (200, 204), f"{st}")

    # ── 3. 报告模板 CRUD ──
    print("\n[报告模板]")
    st, tpl = call("POST", "/report-templates", {
        "name": f"测试模板-{stamp}", "description": "CRUD",
        "report_type": "pentest",
        "sections": [{"key": "cover", "title": "封面", "enabled": True}],
    }, tok)
    tid = tpl.get("id") if isinstance(tpl, dict) else None
    check("创建模板", st in (200, 201) and tid, f"{st} {tpl}"[:120])
    if tid:
        st, _ = call("PUT", f"/report-templates/{tid}", {"name": f"改后-{stamp}"}, tok)
        check("更新模板", st == 200, f"{st}")
        st, _ = call("DELETE", f"/report-templates/{tid}", tok=tok)
        check("删除模板", st in (200, 204), f"{st}")

    # ── 4. 用户 CRUD ──
    print("\n[用户]")
    uname = f"crud_user_{stamp}"
    st, u = call("POST", "/auth/users", {"username": uname, "password": "Test@123456",
                                         "role": "engineer"}, tok)
    uid = u.get("id") if isinstance(u, dict) else None
    check("创建用户", st in (200, 201) and uid, f"{st} {u}"[:120])
    if uid:
        st, _ = call("PUT", f"/auth/users/{uid}", {"role": "viewer"}, tok)
        check("修改角色", st == 200, f"{st}")
        st, _ = call("POST", "/auth/users", {"username": uname, "password": "Test@123456",
                                             "role": "admin"}, tok)
        check("拒绝重复用户名", st in (400, 409), f"实际 {st}")
        st, _ = call("POST", "/auth/users", {"username": "ab", "password": "x", "role": "admin"}, tok)
        check("拒绝过短用户名/密码", st in (400, 422), f"实际 {st}")
        st, _ = call("DELETE", f"/auth/users/{uid}", tok=tok)
        check("删除用户", st in (200, 204), f"{st}")

    # ── 5. 知识库 CRUD ──
    print("\n[知识库]")
    st, k = call("POST", "/knowledge", {
        "title": f"CRUD知识-{stamp}", "content": "测试内容",
        "category": "cve", "severity": "high",
    }, tok)
    kid = k.get("id") if isinstance(k, dict) else None
    check("创建知识条目", st in (200, 201) and kid, f"{st} {k}"[:120])
    if kid:
        st, _ = call("GET", f"/knowledge/{kid}", tok=tok)
        check("读取知识条目", st == 200, f"{st}")
        st, _ = call("DELETE", f"/knowledge/{kid}", tok=tok)
        check("删除知识条目", st in (200, 204), f"{st}")

    # ── 6. 插件开关 ──
    print("\n[插件]")
    st, pl = call("GET", "/plugins", tok=tok)
    plist = pl.get("items") if isinstance(pl, dict) else pl
    if isinstance(plist, list) and plist:
        p = plist[0]
        captured = p.get("id") or p.get("name")
        before = p.get("enabled")
        st, _ = call("PUT", f"/plugins/{captured}/toggle", tok=tok)
        check("切换插件开关", st == 200, f"{st}")
        st, _ = call("PUT", f"/plugins/{captured}/toggle", tok=tok)
        check("切回原状态", st == 200, f"{st}")
        st, pl2 = call("GET", "/plugins", tok=tok)
        plist2 = pl2.get("items") if isinstance(pl2, dict) else pl2
        now = next((x.get("enabled") for x in plist2 if (x.get("id") or x.get("name")) == captured), None)
        check("开关状态正确恢复", now == before, f"before={before} now={now}")
    st, _ = call("POST", "/plugins/reload", tok=tok)
    check("重载插件", st == 200, f"{st}")

    # ── 7. 全局视图 ──
    print("\n[全局视图]")
    for ep in ["/global/scans", "/global/findings", "/global/assets", "/dashboard/summary"]:
        st, d = call("GET", ep, tok=tok)
        check(f"GET {ep}", st == 200, f"{st} {str(d)[:80]}")

    # ── 8. 清理 ──
    print("\n[清理]")
    if pid:
        st, _ = call("DELETE", f"/projects/{pid}", tok=tok)
        check("删除项目", st in (200, 204), f"{st}")
        st, _ = call("GET", f"/projects/{pid}", tok=tok)
        check("删除后不可读（应 404）", st == 404, f"实际 {st}")

    ok = sum(1 for _, c, _ in results if c)
    print(f"\n{'='*40}\n{ok}/{len(results)} 通过")
    fails = [(n, d) for n, c, d in results if not c]
    if fails:
        print("\n失败项:")
        for n, d in fails:
            print(f"  ✗ {n}  {d}")
    with open("/tmp/crud_results.json", "w") as fp:
        json.dump(results, fp, ensure_ascii=False, indent=1)
    return 0 if not fails else 2


if __name__ == "__main__":
    sys.exit(main())