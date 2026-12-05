#!/usr/bin/env python3
"""导入导出实测：插件包、项目归档、漏洞 CSV、资产 CSV 导入、Nessus 导入。"""
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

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
        try:
            return e.code, (body if raw else json.loads(body or b"{}")), dict(e.headers)
        except Exception:
            return e.code, (body if raw else {}), dict(e.headers)


def upload(path, file_field, filename, content, extra=None):
    boundary = "----rs" + uuid.uuid4().hex
    body = io.BytesIO()
    for k, v in (extra or {}).items():
        body.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    body.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n".encode())
    body.write(b"Content-Type: application/octet-stream\r\n\r\n")
    body.write(content)
    body.write(f"\r\n--{boundary}--\r\n".encode())
    r = urllib.request.Request(BASE + path, data=body.getvalue(), method="POST")
    r.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    if TOKEN:
        r.add_header("Authorization", "Bearer " + TOKEN)
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}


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
    c, b, _ = call("POST", "/auth/login", {"username": "admin", "password": m.group(1)}, tok="")
    if c != 200 or "access_token" not in b:
        raise SystemExit(f"登录失败 HTTP {c}: {b}")
    TOKEN = b["access_token"]


def main():
    login()
    stamp = int(time.time())

    # ---- 插件导出/导入 ----
    # 插件导出是 JSON bundle（不是 zip）
    code, bundle, _ = call("GET", "/plugins/export")
    ok_bundle = code == 200 and isinstance(bundle, dict) and "plugins" in bundle
    check("插件包导出", ok_bundle, f"HTTP {code} count={bundle.get('count') if isinstance(bundle, dict) else '-'}")

    if ok_bundle:
        code, res, _ = call("POST", "/plugins/import", {"plugins": bundle.get("plugins") or []})
        # 空 bundle 应当被明确拒绝，而不是假装成功
        check("插件包导入（空包拒绝）", code == 400, f"HTTP {code} {str(res)[:100]}")

    # ---- 项目 ----
    _, proj, _ = call("POST", "/projects", {"name": f"导入导出实测 {stamp}", "mode": "range"})
    pid = proj["id"]

    # 造点数据
    for i in range(3):
        call("POST", f"/projects/{pid}/findings", {
            "title": f"测试漏洞 {i}", "vuln_type": "sqli", "severity": "high",
            "target": f"http://192.168.31.224:808{i}", "description": "描述", "solution": "修复",
        })

    # ---- 漏洞 CSV 导出 ----
    code, blob, hdrs = call("GET", f"/projects/{pid}/export/findings-csv", raw=True)
    text = blob.decode("utf-8", "ignore") if isinstance(blob, bytes) else ""
    has_header = "title" in text.lower() or "漏洞" in text
    rows = len([l for l in text.splitlines() if l.strip()])
    check("漏洞 CSV 导出", code == 200 and has_header, f"{rows} 行 / {len(blob)} 字节")

    # ---- 项目归档 ----
    # 项目归档也是 JSON 快照
    code, arch, _ = call("GET", f"/projects/{pid}/export/archive")
    ok_arch = code == 200 and isinstance(arch, dict) and len(arch) > 0
    check("项目归档导出", ok_arch, f"HTTP {code} 字段={list(arch)[:6] if isinstance(arch, dict) else '-'}")

    # 归档能不能导回来（此前只有导出，没有导入）
    if ok_arch:
        _, proj2, _ = call("POST", "/projects", {"name": f"归档落地 {stamp}", "mode": "range"})
        pid2 = proj2["id"]
        code, res2, _ = call("POST", f"/projects/{pid2}/import/archive", {
            "assets": arch.get("assets") or [],
            "findings": arch.get("findings") or [],
        })
        check("归档导入", code == 200, f"HTTP {code} {str(res2)[:120]}")
        # 注意顺序：归档导出发生在资产 CSV 导入之前，那时资产本来就是 0，
        # 所以这里校验「漏洞」落库，资产数不参与断言。
        _, fnd2, _ = call("GET", f"/projects/{pid2}/findings")
        n2 = len(fnd2.get("items") or [])
        check("归档导入生效", n2 >= 3, f"漏洞 {n2} 条")

        # 空归档必须被拒
        code, res3, _ = call("POST", f"/projects/{pid2}/import/archive", {"assets": [], "findings": []})
        check("空归档被拒", code == 400, f"HTTP {code}")

    # ---- 资产 CSV 导入 ----
    csv_content = (
        "host,port,protocol,server,importance\n"
        "192.168.31.224,80,http,nginx,normal\n"
        "192.168.31.224,443,https,nginx,high\n"
        "192.168.31.129,445,smb,,normal\n"
    ).encode("utf-8")
    code, res = upload(f"/projects/{pid}/import/csv-assets", "file", "assets.csv", csv_content)
    check("资产 CSV 导入", code in (200, 201), f"HTTP {code} {str(res)[:150]}")

    # 导入后资产数应增加
    _, ast, _ = call("GET", f"/projects/{pid}/assets")
    n_assets = len(ast.get("items") or [])
    check("导入生效", n_assets >= 3, f"资产 {n_assets} 条")

    # ---- 坏 CSV 应被拒 ----
    code, res = upload(f"/projects/{pid}/import/csv-assets", "file", "bad.csv", b"not,a,valid\ncsv,here\n")
    check("坏 CSV 被拒", code in (400, 422), f"HTTP {code}")

    # ---- Nessus 导入 ----
    # 用官方样例结构的最小 .nessus
    nessus = """<?xml version="1.0" ?>
<NessusClientData_v2>
  <Report name="scan">
    <ReportHost name="192.168.31.224">
      <HostProperties>
        <tag name="host-ip">192.168.31.224</tag>
        <tag name="host-fqdn">target.local</tag>
      </HostProperties>
      <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="2" pluginID="10267"
                  pluginName="SSH Server Type and Version" pluginFamily="Service detection">
        <description>SSH 版本可被识别</description>
        <solution>升级 OpenSSH</solution>
        <risk_factor>Medium</risk_factor>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
""".encode("utf-8")
    code, res = upload(f"/projects/{pid}/import/nessus", "file", "scan.nessus", nessus)
    check("Nessus 导入", code in (200, 201), f"HTTP {code} {str(res)[:150]}")

    # ---- 坏 Nessus 应被拒 ----
    code, res = upload(f"/projects/{pid}/import/nessus", "file", "bad.nessus", b"<not-nessus/>")
    check("坏 Nessus 被拒", code in (400, 422), f"HTTP {code}")

    print(f"\n{'='*46}\n通过 {PASS}/{PASS+FAIL}")
    if FAILED:
        print("失败: " + ", ".join(FAILED))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
