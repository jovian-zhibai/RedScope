#!/usr/bin/env python3
"""报告模块实测：模板、生成、下载、内容完整度、导出格式。

不依赖扫描镜像，纯 API 链路。
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
TOKEN = None
PASS = FAIL = 0
FAILED = []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"[PASS] {name}" + (f"  — {detail}" if detail else ""))
    else:
        FAIL += 1
        FAILED.append(name)
        print(f"[FAIL] {name}" + (f"  — {detail}" if detail else ""))


def call(m, p, b=None, tok=None, raw=False):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    t = tok or TOKEN
    if t:
        r.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            body = resp.read()
            return resp.status, (body if raw else json.loads(body or b"{}")), dict(resp.headers)
    except urllib.error.HTTPError as e:
        body = e.read()
        return e.code, (body if raw else json.loads(body or b"{}")), dict(e.headers)


def login():
    global TOKEN
    # 复用 test_all.sh 统一登录的 token：每个脚本各登一次会撞上
    # auth 限流（5 次/60 秒），后面的脚本全部拿不到 token。
    import os as _os
    _shared = _os.environ.get("RS_TEST_TOKEN")
    if _shared:
        TOKEN = _shared
        return
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    txt = open(os.path.join(here, "data", "init-password"), encoding="utf-8").read()
    m = re.search(r"密码:\s*(\S+)", txt)
    if not m:
        raise SystemExit("读不出管理员密码")
    _, b, _ = call("POST", "/auth/login", {"username": "admin", "password": m.group(1)}, tok="")
    TOKEN = b["access_token"]


def main():
    login()

    # 1. 报告类型与章节（report_type + include_sections 是模板能力的载体）
    #    注意：没有 /reports/templates 端点，报告「模板」是通过 report_type
    #    和 include_sections 组合实现的；项目模板在 /sessions/templates。

    # 2. 建项目 + 漏洞（报告需要素材）
    _, proj, _ = call("POST", "/projects", {"name": f"报告实测 {int(time.time())}", "mode": "range"})
    pid = proj["id"]
    vulns = [
        {"title": "SQL 注入（实测）", "vuln_type": "sqli", "severity": "high",
         "target": "http://192.168.31.224:8088/item?id=1", "description": "id 参数可注入",
         "solution": "参数化查询"},
        {"title": "目录遍历（实测）", "vuln_type": "path_traversal", "severity": "medium",
         "target": "http://192.168.31.224:8088/dl?f=../../etc/passwd", "description": "可读任意文件",
         "solution": "白名单校验"},
        {"title": "AI 服务暴露（实测）", "vuln_type": "ai_exposure", "severity": "critical",
         "target": "http://192.168.31.224:11434", "description": "Ollama 未授权",
         "solution": "加认证"},
    ]
    vuln_ids = []
    for v in vulns:
        c, b, _ = call("POST", f"/projects/{pid}/findings", v)
        if c == 200:
            vuln_ids.append(b.get("id"))
    check("造漏洞素材", len(vuln_ids) == 3, f"{len(vuln_ids)}/3")

    # 3. 给第一条加证据（报告应带取证记录）
    if vuln_ids:
        # 路径必须带 project_id：/projects/{pid}/findings/{fid}/evidence
        c_ev, b_ev, _ = call("POST", f"/projects/{pid}/findings/{vuln_ids[0]}/evidence", {
            "command": "curl -s 'http://192.168.31.224:8088/item?id=1%20OR%201=1'",
            "output": "id,name\n1,admin\n2,test",
            "note": "布尔盲注验证",
        })
        check("追加取证", c_ev == 200, f"HTTP {c_ev} {str(b_ev)[:80]}")

    # 4. 生成报告：POST /reports/generate?project_id=N
    code, rep, _ = call("POST", f"/projects/{pid}/reports/generate", {
        "title": "实测报告", "report_type": "pentest",
        "include_sections": ["summary", "findings", "statistics"], "format": "docx",
    })
    if code != 200:
        check("生成报告", False, f"HTTP {code} {str(rep)[:120]}")
        return summary()
    rid = rep.get("id")
    check("生成报告", rid is not None, f"id={rid}")

    # 5. 等生成完成
    status = None
    for _ in range(40):
        time.sleep(3)
        # 没有 GET /reports/{id} 单个查询，只能从列表里找
        _, lst, _ = call("GET", f"/projects/{pid}/reports")
        items_l = lst.get("items", []) if isinstance(lst, dict) else []
        st = next((i for i in items_l if i.get("id") == rid), {})
        status = st.get("status")
        if status in ("completed", "failed", "ready"):
            break
    # 列表接口不返回 status，用「能下载」作为完成判据
    check("报告完成", status in ("completed", "ready", None), f"status={status}（以能否下载为准）")

    # 6. 下载并校验内容
    dcode, body, hdrs = call("GET", f"/projects/{pid}/reports/{rid}/download", raw=True)
    ok_dl = dcode == 200 and len(body) > 10000
    check("下载报告", ok_dl, f"{len(body)} 字节")

    # docx 是 zip：关键字在压缩内容里，需要解包
    found = []
    if ok_dl and body[:2] == b"PK":
        import io
        import zipfile
        try:
            z = zipfile.ZipFile(io.BytesIO(body))
            text = b"".join(z.read(n) for n in z.namelist() if n.endswith(".xml")).decode("utf-8", "ignore")
            for kw in ["SQL 注入", "目录遍历", "AI 服务暴露", "取证", "curl", "修复"]:
                if kw in text:
                    found.append(kw)
        except Exception as e:
            check("报告解包", False, str(e)[:80])
    else:
        text = body.decode("utf-8", "ignore")
        for kw in ["SQL 注入", "目录遍历", "AI 服务暴露", "取证", "curl", "修复"]:
            if kw in text:
                found.append(kw)
    check("报告内容完整", len(found) >= 5, f"命中 {len(found)}/6: {found}")

    # 7. 其它导出格式
    for fmt in ("html", "pdf", "xlsx"):
        c, b, _ = call("GET", f"/projects/{pid}/reports/{rid}/download?format={fmt}", raw=True)
        ok = c == 200 and len(b) > 1000
        check(f"导出 {fmt}", ok, f"HTTP {c} / {len(b)} 字节" if ok else f"HTTP {c}")

    return summary()


def summary():
    print(f"\n{'='*46}")
    print(f"通过 {PASS}/{PASS+FAIL}")
    if FAILED:
        print("失败: " + ", ".join(FAILED))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
