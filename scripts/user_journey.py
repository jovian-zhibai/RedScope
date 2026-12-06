#!/usr/bin/env python3
"""模拟真实用户：从零开始走一次完整交付。

不是测接口通不通，是测「一个新客户能不能顺利干完活」：
每一步都要看耗时、看报错、看有没有走不下去的地方。

流程（照着使用指南走）：
  1. 登录
  2. 建项目（填客户名、授权期）
  3. 配范围
  4. 配凭据
  5. 跑扫描（DVWA，多引擎）
  6. 看漏洞列表（排序、过滤）
  7. 标一条误报
  8. 生成报告
  9. 标记一条已修复 + 复测
  10. 重新生成报告
  11. 清理

每一步记录耗时和异常。超过 3 秒的步骤标黄，报错标红。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import date, timedelta

API = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"

steps = []


def call(m, p, b=None, tok=None, t=900):
    r = urllib.request.Request(API + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            raw = resp.read()
            ms = int((time.time() - t0) * 1000)
            return resp.status, (json.loads(raw) if raw else {}), ms
    except urllib.error.HTTPError as e:
        ms = int((time.time() - t0) * 1000)
        try:
            return e.code, json.loads(e.read() or b"{}"), ms
        except Exception:
            return e.code, {}, ms
    except Exception as e:
        return 0, {"_err": str(e)[:150]}, int((time.time() - t0) * 1000)


def step(name, ok, cost_ms=0, note=""):
    steps.append({"step": name, "ok": ok, "ms": cost_ms, "note": note})
    flag = "✓" if ok else "✗"
    slow = "  [慢]" if cost_ms > 3000 else ""
    print(f"  {flag} {name}  ({cost_ms}ms){slow}" + (f"  ← {note}" if note else ""))


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    print("=== 1. 登录 ===")
    st, lg, ms = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = lg.get("access_token")
    step("管理员登录", st == 200 and bool(tok), ms, "" if tok else str(lg)[:80])
    if not tok:
        return 1

    print("\n=== 2. 建项目（客户名 + 授权期）===")
    today = date.today()
    st, proj, ms = call("POST", "/projects", {
        "name": "真实流程-客户A-渗透测试",
        "mode": "combat",
        "client_name": "示例客户有限公司",
        "description": "模拟真实交付流程",
        "auth_start_date": today.isoformat(),
        "auth_end_date": (today + timedelta(days=30)).isoformat(),
        "scan_intensity": "unlimited",
    }, tok)
    pid = proj.get("id") if isinstance(proj, dict) else None
    step("创建项目", st == 200 and bool(pid), ms, "" if pid else str(proj)[:100])

    print("\n=== 3. 配授权范围 ===")
    st, r, ms = call("POST", f"/projects/{pid}/scope",
                     {"rule_type": "include", "target_type": "ip",
                      "target_value": "host.docker.internal"}, tok)
    step("添加 include 规则", st == 200, ms, "" if st == 200 else str(r)[:80])

    st, r, ms = call("POST", f"/projects/{pid}/scope",
                     {"rule_type": "exclude", "target_type": "ip",
                      "target_value": "10.99.99.99"}, tok)
    step("添加 exclude 规则", st == 200, ms)

    st, sl, ms = call("GET", f"/projects/{pid}/scope", tok=tok)
    items = sl.get("items") if isinstance(sl, dict) else sl
    items = items if isinstance(items, list) else []
    step("读取范围规则", st == 200 and len(items or []) == 2, ms, f"实际 {len(items or [])} 条")

    print("\n=== 4. 跑扫描（4 个内置引擎）===")
    st, sc, ms = call("POST", f"/projects/{pid}/scans", {
        "task_name": "真实流程扫描",
        "scan_strategy": "deep",
        "engines": ["param-fuzz", "authz-check", "web-attacks", "ssrf-check"],
        "targets": [DVWA],
        "auth": {
            "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
            "security": "low",
            "accounts": [
                {"user": "admin", "pass": "1", "role": "high"},
                {"user": "gordonb", "pass": "abc123", "role": "low"},
            ],
            "options": {"csrf": True, "upload": True, "weak_pass": True},
            "users": [{"user": "gordonb"}],
        },
    }, tok)
    sid = sc.get("id") if isinstance(sc, dict) else None
    step("提交扫描", st == 200 and bool(sid), ms, "" if sid else str(sc)[:100])

    if sid:
        t0 = time.time()
        last_pct = -1
        stalled = 0
        for i in range(240):
            time.sleep(5)
            _, s, _ = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
            pct = s.get("progress", 0)
            if pct == last_pct:
                stalled += 5
            else:
                stalled = 0
                last_pct = pct
                print(f"      进度 {pct}%")
            if s.get("status") in ("completed", "failed"):
                cost = int((time.time() - t0) * 1000)
                step("扫描完成", s.get("status") == "completed", cost,
                     f"{s.get('vulns_found')} 条漏洞")
                if stalled >= 60:
                    step("进度是否会卡住", False, 0, f"最后 {stalled}s 无变化")
                break

    print("\n=== 5. 看漏洞列表 ===")
    st, fs, ms = call("GET", f"/projects/{pid}/findings?limit=100", tok=tok)
    items = fs.get("items") if isinstance(fs, dict) else fs
    items = items if isinstance(items, list) else []
    n = len(items or [])
    step("读取漏洞列表", st == 200, ms, f"{n} 条")

    # 按等级过滤
    st, fs2, ms = call("GET", f"/projects/{pid}/findings?limit=100&severity=high", tok=tok)
    hi = (fs2.get("items") if isinstance(fs2, dict) else fs2)
    hi = hi if isinstance(hi, list) else []
    step("按等级过滤", st == 200 and len(hi) <= n, ms, f"high {len(hi)} 条")

    print("\n=== 6. 标记误报 ===")
    if items:
        fid = items[0]["id"]
        st, _, ms = call("PUT", f"/projects/{pid}/findings/{fid}",
                         {"is_false_positive": True}, tok)
        step("标记误报", st == 200, ms)
        st, d, ms = call("GET", f"/projects/{pid}/findings/{fid}", tok=tok)
        step("误报状态生效", bool(d.get("is_false_positive")), ms)

    print("\n=== 7. 生成报告 ===")
    t0 = time.time()
    st, rep, ms = call("POST", f"/projects/{pid}/reports/generate", {"template_id": 1}, tok)
    rid = rep.get("id") if isinstance(rep, dict) else None
    step("提交报告生成", st == 200 and bool(rid), ms)

    for _ in range(30):
        time.sleep(3)
        _, rl, _ = call("GET", f"/projects/{pid}/reports", tok=tok)
        ritems = rl.get("items") if isinstance(rl, dict) else rl
        ritems = ritems if isinstance(ritems, list) else []
        got = [r for r in (ritems or []) if r.get("id") == rid and r.get("file_path")]
        if got:
            step("报告生成完成", True, int((time.time() - t0) * 1000),
                 got[0].get("file_path", "")[-40:])
            break
    else:
        step("报告生成完成", False, int((time.time() - t0) * 1000), "30 次轮询仍未生成")

    print("\n=== 8. 标记已修复 + 复测 ===")
    if items:
        fid2 = items[1]["id"] if len(items) > 1 else items[0]["id"]
        st, _, ms = call("PUT", f"/projects/{pid}/findings/{fid2}",
                         {"fix_status": "retest_pending"}, tok)
        step("标记待复测", st == 200, ms)
        st, rt, ms = call("POST", f"/projects/{pid}/findings/{fid2}/retest",
                          {"result": "fixed", "note": "真实流程验证"}, tok)
        step("记录复测", st == 200 and rt.get("retest_result") == "fixed", ms)

    print("\n=== 9. 重新生成报告（复测后）===")
    st, rep2, ms = call("POST", f"/projects/{pid}/reports/generate", {"template_id": 1}, tok)
    step("重新生成报告", st == 200, ms)
    time.sleep(15)

    print("\n=== 10. 清理 ===")
    st, _, ms = call("DELETE", f"/projects/{pid}", tok=tok)
    step("删除项目", st in (200, 204), ms)

    # 汇总
    ok = sum(1 for s in steps if s["ok"])
    slow = [s for s in steps if s["ms"] > 3000]
    print(f"\n{'='*50}")
    print(f"{ok}/{len(steps)} 步通过")
    if slow:
        print(f"慢操作（>3s）: {len(slow)} 个")
        for s in slow:
            print(f"  {s['step']}  {s['ms']}ms")
    fails = [s for s in steps if not s["ok"]]
    if fails:
        print("失败:")
        for s in fails:
            print(f"  ✗ {s['step']}  {s['note']}")
    with open("/tmp/user_journey.json", "w") as f:
        json.dump(steps, f, ensure_ascii=False, indent=1)
    return 0 if not fails else 2


if __name__ == "__main__":
    sys.exit(main())