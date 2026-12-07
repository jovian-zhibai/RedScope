#!/usr/bin/env python3
"""RedScope 冒烟测试（CI 与本地通用）。

覆盖：健康检查、登录、建项目、五个工具接口、漏洞+取证、报告生成与内容核验。

用法：
    python3 scripts/e2e_smoke.py                  # 自动找初始密码
    RS_ADMIN_PASSWORD=xxx python3 scripts/e2e_smoke.py
    RS_BASE=http://127.0.0.1:8000 python3 scripts/e2e_smoke.py
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile

BASE = os.environ.get("RS_BASE", "http://127.0.0.1:8000") + "/api/v1"
TOKEN = None
PID = None
RESULTS = []


def read_admin_password() -> str:
    env = os.environ.get("RS_ADMIN_PASSWORD")
    if env:
        return env
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for p in (os.path.join(here, "data", "init-password"), "/app/data/init-password"):
        if os.path.exists(p):
            txt = open(p, encoding="utf-8", errors="replace").read()
            m = re.search(r"密码:\s*(\S+)", txt)
            if m:
                return m.group(1)
    return ""


def call(method, path, body=None, token=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=45) as resp:
            payload = resp.read()
            return resp.status, (payload if raw else json.loads(payload or b"{}"))
    except urllib.error.HTTPError as e:
        body_b = e.read()
        try:
            return e.code, json.loads(body_b or b"{}")
        except Exception:
            return e.code, {"_raw": body_b[:200].decode(errors="replace")}
    except Exception as e:
        return 0, {"_err": str(e)}


def upload(path, filename, blob, token):
    """手搓 multipart/form-data，避免额外依赖。"""
    boundary = "----RSBoundary" + str(int(time.time() * 1000))
    body = b""
    body += ("--" + boundary + "\r\n").encode()
    body += f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode()
    body += b"Content-Type: application/octet-stream\r\n\r\n"
    body += blob
    body += ("\r\n--" + boundary + "--\r\n").encode()

    r = urllib.request.Request(BASE + path, data=body, method="POST")
    r.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def step(name, ok, detail=""):
    RESULTS.append(ok)
    print(("[PASS] " if ok else "[FAIL] ") + name + (f"  — {detail}" if detail else ""))
    return ok


def main():
    global TOKEN, PID

    try:
        with urllib.request.urlopen(BASE.replace("/api/v1", "") + "/api/health", timeout=15) as r:
            health = json.loads(r.read() or b"{}")
    except Exception as e:
        print("[FAIL] health —", e)
        return 1
    step("health", health.get("status") == "ok", f"db={health.get('database')} redis={health.get('redis')}")

    pwd = read_admin_password()
    if not pwd:
        print("[FAIL] 找不到管理员初始密码（data/init-password 或 RS_ADMIN_PASSWORD）")
        return 1
    # 复用 test_all.sh 统一登录的 token：每个脚本各登一次会撞上 auth 限流
    # （5 次/60 秒），后面的套件全部拿不到 token。
    shared = os.environ.get("RS_TEST_TOKEN")
    if shared:
        TOKEN = shared
        step("admin 登录", True, "复用 test_all.sh 的 token")
    else:
        code, b = call("POST", "/auth/login", {"username": "admin", "password": pwd})
        TOKEN = b.get("access_token")
        step("admin 登录", code == 200 and bool(TOKEN))

    code, b = call("GET", "/auth/me", token=TOKEN)
    step("当前用户", code == 200, f"{b.get('username')} / {b.get('role')}")

    code, b = call("POST", "/projects", {
        "name": f"CI 冒烟 {int(time.time())}", "mode": "range", "description": "自动化",
    }, token=TOKEN)
    PID = b.get("id")
    step("建项目", code == 200 and bool(PID), f"id={PID}")
    if not PID:
        return 1

    code, b = call("GET", "/tools/reverse-shell/options", token=TOKEN)
    step("反弹Shell 选项", code == 200 and len(b.get("items", [])) >= 15, f"{len(b.get('items', []))} 个")

    code, b = call("GET", "/tools/reverse-shell?ip=10.0.0.1&port=4444&kind=bash&encoding=none", token=TOKEN)
    step("反弹Shell bash", code == 200 and "/dev/tcp/10.0.0.1/4444" in (b.get("command") or ""), (b.get("command") or "")[:40])

    code, b = call("GET", "/tools/reverse-shell?ip=10.0.0.1&port=4444&kind=powershell-b64&encoding=none", token=TOKEN)
    cmd = b.get("command") or ""
    step("反弹Shell PS-B64", code == 200 and "-Enc" in cmd and len(cmd) > 200, f"{len(cmd)} 字符")

    code, b = call("GET", "/tools/listener?port=4444&kind=rlwrap", token=TOKEN)
    step("监听命令", code == 200 and "rlwrap" in (b.get("command") or ""))

    code, b = call("GET", "/tools/ai-scan/signatures", token=TOKEN)
    step("AI 指纹库", code == 200 and len(b.get("items", [])) >= 15, f"{len(b.get('items', []))} 条")

    code, b = call("POST", "/tools/ai-scan", {"targets": ["127.0.0.1:8000"], "timeout": 2}, token=TOKEN)
    step("AI 扫描接口", code == 200 and "items" in b)

    code, b = call("GET", "/tools/cicd/rules", token=TOKEN)
    step("CI/CD 规则", code == 200 and len(b.get("rules", [])) >= 6, f"{len(b.get('rules', []))} 条")

    bad_wf = (
        "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n      - uses: some/action@v1\n"
        "      - run: curl -fsSL https://x.sh | bash\n"
    )
    code, b = call("POST", "/tools/cicd/audit", {"files": {"ci.yml": bad_wf}}, token=TOKEN)
    got = {f["rule"] for f in b.get("items", [])}
    want = {"PR_TARGET_CHECKOUT", "PR_TARGET", "SCRIPT_INJECTION", "PERM_WRITE_ALL", "ACTION_UNPINNED", "CURL_PIPE_SHELL"}
    step("CI/CD 检出", want.issubset(got), f"{sorted(got)}")

    log = (
        '10.0.0.9 - - [05/Dec/2026:10:01:02 +0800] "GET /?id=1%20union%20select%201,2,3 HTTP/1.1" 200 1024 "-" "sqlmap/1.7"\n'
        '10.0.0.9 - - [05/Dec/2026:10:01:05 +0800] "GET /admin/../../../etc/passwd HTTP/1.1" 403 162 "-" "sqlmap/1.7"\n'
        '10.0.0.9 - - [05/Dec/2026:10:01:08 +0800] "GET /upload/shell.php?cmd=id HTTP/1.1" 200 38 "-" "Mozilla/5.0"\n'
        '10.0.0.7 - - [05/Dec/2026:10:03:00 +0800] "GET /index.html HTTP/1.1" 200 5120 "-" "Mozilla/5.0"\n'
    )
    code, b = call("POST", "/tools/log/analyze", {"content": log, "format": "auto"}, token=TOKEN)
    hit = set(b.get("summary", {}).keys())
    step("日志分析", code == 200 and {"sqli", "path_traversal", "webshell"}.issubset(hit), f"{sorted(hit)}")

    code, b = call("POST", f"/projects/{PID}/findings", {
        "title": "冒烟：SQL 注入", "vuln_type": "sqli", "severity": "high",
        "description": "id 参数注入", "detail": "union select 回显",
        "solution": "参数化查询",
    }, token=TOKEN)
    fid = b.get("id")
    step("建漏洞", code == 200 and bool(fid))

    code, b = call("POST", f"/projects/{PID}/findings/{fid}/evidence", {
        "type": "manual",
        "curl": "curl -s 'http://target/?id=1 union select 1,2,3'",
        "response": "HTTP/1.1 200 OK\n\n1,2,3",
        "note": "union 回显",
    }, token=TOKEN)
    step("追加证据", code == 200 and b.get("count") == 1)

    # 告警分析：高危信号要进"必须核查"，监控/漏扫要进"疑似误报"
    alert_csv = (
        "时间,源IP,目的IP,规则名称,级别,详情\n"
        "2026-12-05 10:01:02,203.0.113.9,10.0.0.5,SQL注入攻击,高危,/?id=1 union select 1,2,3\n"
        "2026-12-05 10:01:05,203.0.113.9,10.0.0.5,WebShell通信,严重,/upload/shell.php?cmd=id\n"
        "2026-12-05 10:02:11,198.51.100.7,10.0.0.5,暴力破解,中危,POST /api/login\n"
        "2026-12-05 10:02:15,198.51.100.7,10.0.0.5,暴力破解,中危,POST /api/login\n"
        "2026-12-05 10:03:00,192.0.2.50,10.0.0.5,疑似扫描,低危,UptimeRobot 健康检查\n"
        "2026-12-05 10:04:00,192.0.2.51,10.0.0.5,疑似扫描,低危,内网漏扫任务 nmap 探测\n"
    )
    code, b = call("POST", "/tools/alert/triage", {"content": alert_csv, "format": "csv"}, token=TOKEN)
    mc = [x["rule"] for x in b.get("must_check", [])]
    fp = [x["rule"] for x in b.get("likely_false_positive", [])]
    ok = (code == 200 and b.get("rows") == 6
          and any("WebShell" in r for r in mc)
          and any("SQL" in r for r in mc)
          and any("扫描" in r for r in fp))
    step("告警分析", ok, f"必须核查 {mc[:3]} / 疑似误报 {fp[:2]}")

    code, b = call("POST", "/tools/alert/triage",
                   {"content": "colA,colB\n1,2\n", "format": "csv"}, token=TOKEN)
    step("告警分析(列名识别)", code == 200 and bool(b.get("error")), str(b.get("error"))[:40])

    # 工具结果入库：AI 暴露面 → 漏洞，重复导入要跳过
    fake_ai = {"items": [{
        "host": "10.0.0.5", "port": 11434, "service": "Ollama", "level": "critical",
        "risk": "无认证，可拉取模型", "evidence": "Ollama is running",
        "verify_path": "/api/tags", "matched_by": "body",
    }]}
    code, b = call("POST", f"/projects/{PID}/findings/ingest",
                   {"source": "ai_scan", "payload": fake_ai}, token=TOKEN)
    step("结果入库(AI)", code == 200 and b.get("created") == 1, f"created={b.get('created')}")

    code, b = call("POST", f"/projects/{PID}/findings/ingest",
                   {"source": "ai_scan", "payload": fake_ai}, token=TOKEN)
    step("结果入库(去重)", code == 200 and b.get("created") == 0 and b.get("skipped") == 1,
         f"created={b.get('created')} skipped={b.get('skipped')}")

    # 日志分析：5 条同规则同 IP 的命中要聚合成 1 条漏洞
    fake_log = {
        "hits": [
            {"rule": "sqli", "rule_name": "SQL 注入", "level": "high", "ip": "1.2.3.4",
             "path": f"/?id={i}%20union%20select", "raw": f"log line {i}", "ts": "", "status": 200}
            for i in range(5)
        ],
        "by_ip": [{"ip": "1.2.3.4", "count": 5, "total_req": 100}],
    }
    code, b = call("POST", f"/projects/{PID}/findings/ingest",
                   {"source": "log_analysis", "payload": fake_log}, token=TOKEN)
    step("结果入库(日志聚合)", code == 200 and b.get("created") == 1, f"created={b.get('created')}")

    code, b = call("POST", f"/projects/{PID}/findings/ingest",
                   {"source": "not_exist", "payload": {}}, token=TOKEN)
    step("结果入库(未知来源)", code == 400, f"HTTP {code}")

    # 移动应用静态分析：造一个塞满特征的假 APK
    import io as _io, zipfile as _zip
    _buf = _io.BytesIO()
    with _zip.ZipFile(_buf, "w") as _z:
        _z.writestr("AndroidManifest.xml", (
            b"\x03\x00\x08\x00"
            b"android.permission.INTERNET\x00android.permission.READ_SMS\x00"
            b"com.tencent.mm\x00com.alipay\x00"
        ))
        _z.writestr("classes.dex", (
            b"dex\n035\x00"
            b"https://api.smoke-test.cn/v1/user\x00"
            b"AKIAIOSFODNN7EXAMPLE\x00"
            b"certificatePinner\x00Lcom/squareup/okhttp3\x00"
        ))
        _z.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF" + b"libjiagu")
    code, b = upload("/tools/mobile-scan", "smoke.apk", _buf.getvalue(), TOKEN)
    ok = (code == 200 and b.get("type") == "apk"
          and any(d["domain"] == "api.smoke-test.cn" for d in b.get("domains", []))
          and any(s["type"] == "AWS Access Key" for s in b.get("secrets", []))
          and "360 加固" in (b.get("packers") or []))
    step("移动应用(APK)", ok, f"域名 {len(b.get('domains', []))} / 密钥 {len(b.get('secrets', []))} / 加固 {b.get('packers')}")

    code, b = upload("/tools/mobile-scan", "bad.txt", b"not a package", TOKEN)
    step("移动应用(格式校验)", code == 400, f"HTTP {code}")

    # API 越权对比：单身份应被拒；元数据地址应被拒；两身份打同一接口应判为一致
    code, b = call("POST", "/tools/api-diff", {
        "url": "http://backend:8000/api/health", "identities": [{"label": "A", "headers": {}}],
    }, token=TOKEN)
    step("越权对比(单身份)", code == 200 and "至少需要两个身份" in (b.get("error") or ""))

    code, b = call("POST", "/tools/api-diff", {
        "url": "http://169.254.169.254/latest/meta-data/",
        "identities": [{"label": "A", "headers": {}}, {"label": "B", "headers": {}}],
    }, token=TOKEN)
    step("越权对比(元数据拦截)", code == 200 and "平台不代发" in (b.get("error") or ""))

    code, b = call("POST", "/tools/api-diff", {
        "url": "http://backend:8000/api/health",
        "identities": [{"label": "身份A", "headers": {}}, {"label": "身份B", "headers": {}}],
    }, token=TOKEN)
    step("越权对比(两身份一致)", code == 200 and b.get("verdict") == "identical",
         f"verdict={b.get('verdict')}")

    # 复测闭环：复测通过 → 状态变 fixed + 证据入列
    code, b = call("POST", f"/projects/{PID}/findings/{fid}/retest", {
        "result": "fixed",
        "curl": "curl -s 'http://target/?id=1'",
        "response": "HTTP/1.1 200 OK\n\n正常页面，无回显",
        "note": "已改参数化查询，原始 payload 不再回显",
    }, token=TOKEN)
    step("复测记录", code == 200 and b.get("fix_status") == "fixed", f"fix_status={b.get('fix_status')}")

    code, b = call("GET", f"/projects/{PID}/findings/{fid}", token=TOKEN)
    ok = (b.get("retest_result") == "fixed"
          and b.get("fix_status") == "fixed"
          and len(((b.get("evidence") or {}).get("items") or [])) == 2)
    step("复测回写", ok, f"retest={b.get('retest_result')} evidence={len(((b.get('evidence') or {}).get('items') or []))}")

    # 复测未通过：状态应回到 reopen
    code, b = call("POST", f"/projects/{PID}/findings", {
        "title": "冒烟：未修复项", "vuln_type": "xss", "severity": "medium",
        "description": "反射型 XSS", "solution": "输出编码",
    }, token=TOKEN)
    fid2 = b.get("id")
    code, b = call("POST", f"/projects/{PID}/findings/{fid2}/retest", {
        "result": "still", "note": "仍然弹窗",
    }, token=TOKEN)
    step("复测未通过", code == 200 and b.get("fix_status") == "reopen", f"fix_status={b.get('fix_status')}")

    code, b = call("GET", f"/projects/{PID}/findings", token=TOKEN)
    bad = [x for x in b.get("items", []) if x["id"] == fid2]
    step("队列可见", bool(bad) and bad[0].get("fix_status") == "reopen")

    code, b = call("POST", f"/projects/{PID}/reports/generate", {"format": "docx"}, token=TOKEN)
    rid = b.get("id")
    step("生成报告", code == 200 and bool(rid), f"id={rid}")

    blob = None
    for _ in range(25):
        time.sleep(2)
        c, lst = call("GET", f"/projects/{PID}/reports", token=TOKEN)
        me = next((x for x in lst.get("items", []) if x.get("id") == rid), None)
        if me and me.get("has_file"):
            c, blob = call("GET", f"/projects/{PID}/reports/{rid}/download", token=TOKEN, raw=True)
            break
    if blob:
        step("下载报告", len(blob) > 5000, f"{len(blob)} 字节")
        path = "/tmp/redscope_ci_report.docx"
        open(path, "wb").write(blob)
        try:
            with zipfile.ZipFile(path) as z:
                text = re.sub(r"<[^>]+>", "", z.read("word/document.xml").decode("utf-8"))
            keys = ["取证记录", "union select", "复现步骤", "1,2,3", "复测"]
            # 「复测」这一章有两个叫法：模板里叫「复测记录」，默认顺序里
            # _add_retest_section 的兜底标题是「整改复核」。两个都算过。
            retest_ok = ("复测记录" in text) or ("整改复核" in text)
            hit = sum(k in text for k in keys) + (1 if retest_ok else 0)
            step("报告含取证", all(k in text for k in keys) and retest_ok,
                 f"命中 {hit}/{len(keys)+1}")
        except Exception as e:
            step("报告含取证", False, str(e))
    else:
        step("下载报告", False, "等 50 秒仍无文件")

    passed = sum(1 for r in RESULTS if r)
    print(f"\n{'='*46}\n通过 {passed}/{len(RESULTS)}")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
