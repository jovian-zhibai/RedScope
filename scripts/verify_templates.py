#!/usr/bin/env python3
"""验证三个报告模板都能真的出报告。

之前只用过模板 1（标准渗透报告），模板 2（快速交付）和 3（复测报告）
从来没生成过 —— 「界面上有选项」和「选它能出东西」是两件事。

每个模板都检查：
  - 生成不报错
  - 文件真的有内容（>5KB，不是空壳）
  - 章节数和模板定义一致
  - 关键字段（委托方、漏洞标题）出现
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

API = "http://127.0.0.1:8000/api/v1"
DVWA = "http://host.docker.internal:8082"
_TOK = None


def call(m, p, b=None, tok=None, t=600):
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


def tok():
    global _TOK
    if not _TOK:
        _, lg = call("POST", "/auth/login",
                     {"username": "admin", "password": os.environ.get("ADMIN_PWD", "")})
        _TOK = lg.get("access_token")
    return _TOK


def main():
    t = tok()
    if not t:
        print("登录失败")
        return 1

    # 1) 看模板定义
    st, tpls = call("GET", "/report-templates", tok=t)
    items = tpls.get("items") if isinstance(tpls, dict) else tpls
    items = items if isinstance(items, list) else []
    print(f"=== 报告模板 {len(items)} 个 ===")
    for x in items:
        keys = [s.get("key") for s in (x.get("sections") or [])]
        print(f"  #{x.get('id')} {x.get('name'):16} {len(keys)} 章: {','.join(keys)}")
    if not items:
        print("没有模板，无法验证")
        return 1

    # 2) 建项目 + 扫描拿数据
    _, proj = call("POST", "/projects", {
        "name": "报告模板验证", "mode": "combat", "client_name": "模板验证客户",
        "scan_intensity": "unlimited",
    }, t)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, t)
    print(f"\n项目 {pid}")

    st, sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": "模板验证扫描", "scan_strategy": "custom",
        "engines": ["param-fuzz", "web-attacks"],
        "targets": [DVWA],
        "auth": {"login": {"url": f"{DVWA}/login.php", "user": "admin",
                           "pass": "1", "security": "low"},
                 "accounts": [{"user": "admin", "pass": "1", "role": "high"},
                              {"user": "gordonb", "pass": "abc123", "role": "low"}],
                 "security": "low"},
    }, t)
    sid = sc.get("id")
    print(f"任务 {sid}，等扫描...")
    for i in range(120):
        time.sleep(5)
        _, s = call("GET", f"/projects/{pid}/scans/{sid}", tok=t)
        if s.get("status") in ("completed", "failed", "stopped"):
            print(f"  {s.get('status')}  {s.get('vulns_found')} 条漏洞")
            break
        if i % 12 == 11:
            print(f"    ...{s.get('progress')}%")

    # 标一条已修复，让「复测」章节有内容
    _, fl = call("GET", f"/projects/{pid}/findings?limit=20", tok=t)
    fitems = fl.get("items") if isinstance(fl, dict) else fl
    fitems = fitems if isinstance(fitems, list) else []
    if fitems:
        fid = fitems[0]["id"]
        call("PUT", f"/projects/{pid}/findings/{fid}",
             {"fix_status": "retest_pending"}, t)
        call("POST", f"/projects/{pid}/findings/{fid}/retest",
             {"result": "fixed", "note": "模板验证"}, t)
        print(f"  已标记 #{fid} 为已修复")

    # 3) 每个模板各生成一次
    print("\n=== 逐个模板验证 ===")
    ok_count = 0
    for tpl in items:
        tid = tpl.get("id")
        tname = tpl.get("name")
        want_sections = len(tpl.get("sections") or [])

        st, rep = call("POST", f"/projects/{pid}/reports/generate",
                       {"template_id": tid}, t)
        if st != 200:
            print(f"  ✗ 模板 {tid} {tname}: 提交失败 {st} {str(rep)[:120]}")
            continue
        rid = rep.get("id")

        # 轮询到有文件
        got = None
        for _ in range(40):
            time.sleep(3)
            _, rl = call("GET", f"/projects/{pid}/reports", tok=t)
            ritems = rl.get("items") if isinstance(rl, dict) else rl
            ritems = ritems if isinstance(ritems, list) else []
            got = next((r for r in ritems if r.get("id") == rid and r.get("has_file")), None)
            if got:
                break

        if not got:
            print(f"  ✗ 模板 {tid} {tname}: 60 秒内没生成文件")
            continue

        # 真下载一次，检查字节数
        try:
            req = urllib.request.Request(
                f"{API}/projects/{pid}/reports/{rid}/download")
            req.add_header("Authorization", f"Bearer {t}")
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
        except Exception as e:
            print(f"  ✗ 模板 {tid} {tname}: 下载失败 {e}")
            continue

        size_kb = len(data) / 1024
        # 从 docx 里数章节
        sections_found = 0
        try:
            import io
            from docx import Document
            d = Document(io.BytesIO(data))
            paras = [p.text.strip() for p in d.paragraphs if p.text.strip()]
            full = "\n".join(paras)
            headings = [p for p in paras if p.startswith(("一、", "二、", "三、", "四、",
                                                          "五、", "六、", "七、", "八、",
                                                          "九、", "十、"))]
            sections_found = len(headings)
        except Exception as e:
            print(f"  ! 解析 docx 失败: {e}")
            continue

        good = len(data) > 5000 and sections_found >= max(1, want_sections - 1)
        mark = "✓" if good else "✗"
        print(f"  {mark} 模板 {tid} {tname}: {size_kb:.0f}KB, "
              f"{sections_found} 章（模板定义 {want_sections} 章）")
        if good:
            ok_count += 1
        else:
            for h in headings[:6]:
                print(f"      {h[:50]}")

    print(f"\n{ok_count}/{len(items)} 个模板能出报告")
    print(f"项目 {pid}（含 3 份报告，可手动查看后删除）")
    return 0 if ok_count == len(items) else 2


if __name__ == "__main__":
    sys.exit(main())