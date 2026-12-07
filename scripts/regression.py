#!/usr/bin/env python3
"""全链路回归：扫描 → 出漏洞 → 标记 → 复测 → 报告 8 章齐全且已修项不在待办。"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile

BASE = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"


def call(m, p, b=None, tok=None, t=900):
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
    _, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    if not tok:
        print("登录失败")
        return 1
    print("✓ 登录")

    stamp = int(time.time())
    _, proj = call("POST", "/projects", {
        "name": f"回归 {stamp}", "mode": "range", "scan_intensity": "unlimited",
        "client_name": "回归测试客户",
    }, tok)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)

    _, sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"回归 {stamp}", "scan_strategy": "quick",
        "engines": ["param-fuzz", "authz-check", "web-attacks"],
        "targets": [DVWA],
        "auth": {
            "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
            "security": "low",
            "accounts": [{"user": "admin", "pass": "1", "role": "high"},
                         {"user": "gordonb", "pass": "abc123", "role": "low"}],
            "options": {"csrf": True, "upload": True, "weak_pass": True},
            "users": [{"user": "gordonb"}],
        },
    }, tok)
    sid = sc.get("id")
    print(f"✓ 项目 {pid} 任务 {sid}")

    for i in range(180):
        time.sleep(5)
        _, st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        if st.get("status") in ("completed", "failed"):
            print(f"  {st.get('status')} ({i*5}s)")
            break

    _, fs = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
    items = [x for x in (fs.get("items") or []) if isinstance(x, dict)]
    print(f"✓ 漏洞 {len(items)} 条")
    from collections import Counter
    print("  按引擎:", dict(Counter(x.get("found_by") for x in items)))
    if not items:
        print("✗ 没扫出漏洞，后续无法验证复测")
        return 2

    # 挑一条标记并复测
    fid = items[0]["id"]
    call("PUT", f"/projects/{pid}/findings/{fid}", {"fix_status": "retest_pending"}, tok)
    st, rt = call("POST", f"/projects/{pid}/findings/{fid}/retest",
                  {"result": "fixed", "note": "回归验证"}, tok)
    print(f"✓ 复测记录: {st} {rt.get('fix_status')} / {rt.get('retest_result')}")

    # 出报告
    call("POST", f"/projects/{pid}/reports/generate", {"template_id": 1}, tok)
    time.sleep(30)

    # 从 API 拿报告路径，直接读本地文件（脚本跑在 backend 容器里，
    # 容器内没有 docker 命令）
    _, rl = call("GET", f"/projects/{pid}/reports", tok=tok)
    ritems = rl.get("items") if isinstance(rl, dict) else (rl if isinstance(rl, list) else [])
    path = ""
    for r in (ritems or []):
        if isinstance(r, dict) and r.get("file_path"):
            path = r["file_path"]
            break
    if not path:
        print("✗ 报告没生成")
        return 2
    z = zipfile.ZipFile(path)
    texts = re.findall(r"<w:t[^>]*>([^<]*)</w:t>", z.read("word/document.xml").decode())
    full = "".join(texts)

    chapters = [t.strip() for t in texts if re.match(r"^[一二三四五六七八九十][、]", t.strip())]
    print(f"\n报告章节（{len(chapters)} 章）:")
    for c in chapters:
        print("  ", c)

    checks = [
        ("8 章齐全", len(chapters) == 8),
        ("含覆盖范围章节", "测试方法与覆盖范围" in full),
        # 章节标题随模板变（模板 1 叫「复测结果」，默认路径叫「复测记录」），
        # 所以按内容判，不按标题判
        ("含复测记录", "本轮共复测" in full and "复测通过" in full),
        ("含委托方", "回归测试客户" in full),
    ]
    print()
    ok = 0
    for name, passed in checks:
        print(f"  {'✓' if passed else '✗'} {name}")
        ok += 1 if passed else 0

    # 已修的不该在待办里。
    #
    # 必须用**完整标题**匹配，不能截掉「 - 路径」部分：
    # 一个项目里可能有三条「CSRF 防护缺失 - /vulnerabilities/xxx/」，
    # 复测的只有其中一条，另外两条没修、本来就该留在待办里。
    # 截成「CSRF 防护缺失」会把那两条也算进来，判成失败 ——
    # 实测就这样误报过一次（4/5，实际产品行为完全正确）。
    i = full.find("修复优先级建议")
    tail = full[i:] if i >= 0 else ""
    title0 = items[0].get("title", "")
    in_todo = bool(title0) and title0 in tail
    print(f"  {'✓' if not in_todo else '✗'} 已复测项不在修复建议里（{title0[:48]}）")
    ok += 1 if not in_todo else 0

    print(f"\n{ok}/{len(checks)+1} 通过")
    print(f"项目 {pid} / 任务 {sid}")
    return 0 if ok == len(checks) + 1 else 2


if __name__ == "__main__":
    sys.exit(main())