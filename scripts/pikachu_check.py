#!/usr/bin/env python3
"""在 Pikachu 靶场上跑一遍，对照官方漏洞清单算检出率。

为什么选 Pikachu 而不是 Struts2 showcase：
- Struts2 只有一个 CVE，验完就是验完了
- Pikachu 有 12 类漏洞，能看出「哪类能检、哪类检不出」

为什么要对照官方清单：
靶场漏洞是已知的，漏报是可测量的事实（该出的没出就是 bug），
这比「扫出几条」有意义得多。
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
TARGET = "http://192.168.31.248:8081"


def call(method, path, body=None, tok=None, timeout=180):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)}


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    if not pw:
        print("缺 ADMIN_PWD")
        return 1

    _, login = call("POST", "/auth/login", {"username": "admin", "password": pw})
    tok = login.get("access_token", "")
    if not tok:
        print("登录失败:", login)
        return 1
    print("✓ 登录")

    stamp = int(time.time())
    _, proj = call("POST", "/projects",
                   {"name": f"Pikachu 靶场验证 {stamp}", "mode": "range"}, tok)
    pid = proj["id"]
    print(f"✓ 项目 {pid}")

    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip",
          "target_value": "192.168.31.248"}, tok)

    engines = ["httpx", "whatweb", "wafw00f", "dirsearch", "nuclei"]
    _, scan = call("POST", f"/projects/{pid}/scans",
                   {"task_name": f"Pikachu 全引擎 {stamp}",
                    "scan_strategy": "deep",
                    "engines": engines,
                    "targets": [TARGET]}, tok)
    sid = scan["id"]
    print(f"✓ 任务 {sid}，引擎 {'/'.join(engines)}")

    print("\n等待完成...")
    status = ""
    for i in range(120):
        time.sleep(10)
        _, st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        status = st.get("status", "")
        if status in ("completed", "failed"):
            print(f"  {status} ({i*10}s)")
            break
        if i % 6 == 0:
            print(f"  {i*10}s {st.get('progress', '')}")

    print(f"\n项目 ID: {pid}")
    print(f"任务 ID: {sid}")

    # 拉结果
    _, assets = call("GET", f"/projects/{pid}/assets?limit=100", tok=tok)
    _, findings = call("GET", f"/projects/{pid}/findings?limit=200", tok=tok)

    a_items = assets.get("items") if isinstance(assets, dict) else assets
    if not isinstance(a_items, list):
        a_items = []
    a_items = [x for x in a_items if isinstance(x, dict)]

    f_items = findings.get("items") if isinstance(findings, dict) else findings
    if not isinstance(f_items, list):
        f_items = []
    f_items = [x for x in f_items if isinstance(x, dict)]

    print(f"\n资产 {len(a_items)} 条，漏洞 {len(f_items)} 条")

    if f_items:
        print("\n漏洞清单:")
        for f in f_items:
            conf = f.get("confidence", "-")
            print(f"  [{f.get('severity', '?'):<8}] {conf:<6} "
                  f"{f.get('found_by', '?'):<10} {f.get('title', '')[:50]}")

    # 对照 Pikachu 官方漏洞清单
    PIKACHU_VULNS = {
        "暴力破解": ["brute", "force", "暴力", "爆破"],
        "XSS": ["xss", "cross-site"],
        "SQL 注入": ["sql", "injection", "注入"],
        "RCE（命令注入）": ["rce", "command", "命令执行", "os command"],
        "文件包含": ["inclusion", "lfi", "文件包含"],
        "文件下载": ["download", "文件下载"],
        "文件上传": ["upload", "文件上传"],
        "CSRF": ["csrf"],
        "SSRF": ["ssrf"],
        "反序列化": ["deserial", "unserialize", "序列化"],
        "XXE": ["xxe", "xml external"],
        "越权": ["privilege", "越权", "idor"],
    }

    all_text = " ".join(
        f"{f.get('title', '')} {f.get('vuln_type', '')} {f.get('description', '')}"
        for f in f_items
    ).lower()

    print("\n" + "=" * 62)
    print("对照 Pikachu 官方漏洞清单")
    print("=" * 62)
    hit = miss = 0
    for name, kws in PIKACHU_VULNS.items():
        found = any(k in all_text for k in kws)
        if found:
            hit += 1
            print(f"  ✓ 检出  {name}")
        else:
            miss += 1
            print(f"  ✗ 漏报  {name}")

    total = hit + miss
    print(f"\n检出 {hit}/{total} 类（{hit*100//total if total else 0}%）")

    if miss:
        print("\n漏报原因分析（这是下一轮要解决的）:")
        print("  Pikachu 的注入/包含类漏洞都在「带参数的 URL」后面，")
        print("  例如 vul/sqli/sqli_str.php?name=1")
        print("  当前扫描器只打首页和字典路径，不做参数 fuzzing —— 这是结构性缺口。")
    return 0


if __name__ == "__main__":
    sys.exit(main())