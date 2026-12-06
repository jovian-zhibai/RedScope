#!/usr/bin/env python3
"""验证多用户权限：非 admin 不能访问他人项目、不能做管理操作。"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"


def call(m, p, b=None, tok=None, t=60):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            body = resp.read()
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)}


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    st, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("admin 登录失败", st, lg)
        return 1
    print("✓ admin 登录")

    # 造一个 engineer 账号
    st, r = call("POST", "/auth/users", {"username": "eng_test", "password": "Eng@Test123456",
                                    "role": "engineer", "display_name": "测试工程师"}, tok)
    print(f"  建 engineer 账号: {st} {str(r)[:80]}")
    if st == 400 and "已存在" in str(r):
        print("  （已存在，继续用）")

    st, e = call("POST", "/auth/login", {"username": "eng_test", "password": "Eng@Test123456"})
    etok = e.get("access_token")
    print(f"✓ engineer 登录: {st}")
    if not etok:
        print("  登录失败，检查密码策略", e)
        return 1

    # admin 建一个项目
    st, proj = call("POST", "/projects", {"name": "权限测试-admin项目", "mode": "range"}, tok)
    pid = proj.get("id")
    print(f"✓ admin 建项目 #{pid}")

    checks = []

    # 1. engineer 读 admin 的项目详情 → 应 403
    st, _ = call("GET", f"/projects/{pid}", tok=etok)
    checks.append(("读他人项目详情", st, st == 403))

    # 2. engineer 读他人项目的漏洞列表 → 应 403
    st, _ = call("GET", f"/projects/{pid}/findings", tok=etok)
    checks.append(("读他人项目漏洞", st, st == 403))

    # 3. engineer 在他项目里建扫描 → 应 403
    st, _ = call("POST", f"/projects/{pid}/scans", {"task_name": "x", "scan_strategy": "quick",
                                                    "engines": ["nuclei"], "targets": ["http://x"]}, etok)
    checks.append(("在他人项目建扫描", st, st == 403))

    # 4. engineer 建用户 → 应 403（需要 admin）
    st, _ = call("POST", "/auth/users", {"username": "hack", "password": "Hack@Test123456",
                                    "role": "admin"}, etok)
    checks.append(("普通用户建用户", st, st == 403))

    # 5. engineer 删他人项目 → 应 403
    st, _ = call("DELETE", f"/projects/{pid}", tok=etok)
    checks.append(("删他人项目", st, st == 403))

    # 6. engineer 建自己的项目 → 应 200
    st, own = call("POST", "/projects", {"name": "权限测试-engineer项目", "mode": "range"}, etok)
    checks.append(("建自己的项目", st, st == 200))
    own_id = own.get("id") if isinstance(own, dict) else None

    # 7. engineer 读自己项目 → 应 200
    if own_id:
        st, _ = call("GET", f"/projects/{own_id}", tok=etok)
        checks.append(("读自己项目", st, st == 200))

    # 8. engineer 看用户列表 → 应该看不到或受限
    st, ul = call("GET", "/auth/users", tok=etok)
    checks.append(("普通用户列用户", st, st in (200, 403)))

    print("\n权限检查:")
    ok = 0
    for name, code, passed in checks:
        print(f"  {'✓' if passed else '✗'} {name:20} HTTP {code}")
        ok += 1 if passed else 0
    print(f"\n{ok}/{len(checks)} 通过")

    # 清理
    if own_id:
        call("DELETE", f"/projects/{own_id}", tok=etok)
    call("DELETE", f"/projects/{pid}", tok=tok)
    return 0 if ok == len(checks) else 2


if __name__ == "__main__":
    sys.exit(main())