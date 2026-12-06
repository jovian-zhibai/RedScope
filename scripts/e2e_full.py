#!/usr/bin/env python3
"""端到端验证：从登录到出报告，走一遍完整流程。

每一步都打印实际返回值，失败就停，不猜。
用法：python3 scripts/e2e_full.py [目标URL]
"""
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8000/api/v1"
TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://192.168.31.248:8080"
STEP = [0]


def say(msg):
    STEP[0] += 1
    print(f"\n{'='*60}\n[{STEP[0]}] {msg}\n{'='*60}")


def call(method, path, body=None, token=None, timeout=120):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except Exception:
            return e.code, {"_raw": raw[:500].decode(errors="replace")}
    except Exception as e:
        return 0, {"_err": f"{type(e).__name__}: {e}"}


def fail(msg, detail=None):
    print(f"\n  ✗ {msg}")
    if detail:
        print(f"    {json.dumps(detail, ensure_ascii=False)[:600]}")
    sys.exit(1)


# ── 1. 读密码 ────────────────────────────────────────────
say("读取管理员密码")
pwd_file = Path(__file__).resolve().parent.parent / "data" / "init-password"
if not pwd_file.exists():
    fail(f"找不到 {pwd_file}")
content = pwd_file.read_text(encoding="utf-8")
m = re.search(r"密码[:：]\s*(\S+)", content)
if not m:
    fail("密码文件格式不对", {"content": content[:200]})
PASSWORD = m.group(1)
print(f"  密码长度: {len(PASSWORD)}")

# ── 2. 健康 ──────────────────────────────────────────────
say("后端健康检查")
code, health = call("GET", "/health")
if code != 200:
    fail(f"健康检查失败 HTTP {code}", health)
print(f"  {health}")
if health.get("status") != "ok":
    fail("健康状态不是 ok", health)

# ── 3. 登录 ──────────────────────────────────────────────
say("登录")
code, login = call("POST", "/auth/login", {"username": "admin", "password": PASSWORD})
if code != 200 or "access_token" not in login:
    fail(f"登录失败 HTTP {code}", login)
TOKEN = login["access_token"]
print(f"  token 长度: {len(TOKEN)}")

# ── 4. 建项目 ────────────────────────────────────────────
say("创建项目")
name = f"端到端验证 {int(time.time())}"
code, proj = call("POST", "/projects", {"name": name, "mode": "range"}, TOKEN)
if code not in (200, 201) or "id" not in proj:
    fail(f"建项目失败 HTTP {code}", proj)
PID = proj["id"]
print(f"  项目 ID: {PID}  名称: {name}")

# ── 5. 配授权范围 ────────────────────────────────────────
say("配置授权范围")
host = TARGET.split("://", 1)[-1].split(":")[0].split("/")[0]
code, scope = call("POST", f"/projects/{PID}/scope",
                   {"rule_type": "include", "target_type": "ip", "target_value": host}, TOKEN)
if code not in (200, 201):
    fail(f"配授权失败 HTTP {code}", scope)
print(f"  已授权: {host}")

# ── 6. 提交扫描 ──────────────────────────────────────────
say("提交扫描任务")
code, scan = call("POST", f"/projects/{PID}/scans", {
    "task_name": "端到端验证",
    "scan_strategy": "deep",
    "engines": ["httpx", "dirsearch", "nuclei"],
    "targets": [TARGET],
}, TOKEN)
if code not in (200, 201) or "id" not in scan:
    fail(f"提交扫描失败 HTTP {code}", scan)
SID = scan["id"]
print(f"  任务 ID: {SID}  状态: {scan.get('status')}")

# ── 7. 等完成 ────────────────────────────────────────────
say("等待扫描完成（上限 20 分钟）")
deadline = time.time() + 1200
status = ""
while time.time() < deadline:
    time.sleep(15)
    code, st = call("GET", f"/projects/{PID}/scans/{SID}", token=TOKEN, timeout=30)
    if code != 200:
        continue
    status = st.get("status", "")
    elapsed = int(1200 - (deadline - time.time()))
    print(f"  {elapsed}s: {status}")
    if status in ("completed", "failed"):
        break

if status != "completed":
    print(f"\n  最新状态: {status}")
    print("  查容器日志： docker logs redscope-celery_worker-1 --tail 40")
    fail(f"扫描未完成，状态 {status}")

# ── 8. 资产 ──────────────────────────────────────────────
say("检查资产")
code, assets = call("GET", f"/projects/{PID}/assets", token=TOKEN)
if code != 200:
    fail(f"查资产失败 HTTP {code}", assets)
aitems = assets.get("items") or []
print(f"  资产数: {len(aitems)}")
for a in aitems[:5]:
    print(f"    {a.get('host')}:{a.get('port')} {a.get('protocol') or ''}")

# ── 9. 漏洞 ──────────────────────────────────────────────
say("检查漏洞")
code, findings = call("GET", f"/projects/{PID}/findings", token=TOKEN)
if code != 200:
    fail(f"查漏洞失败 HTTP {code}", findings)
fitems = findings.get("items") or []
print(f"  漏洞数: {len(fitems)}")
by_sev = {}
for f in fitems:
    s = f.get("severity", "?")
    by_sev[s] = by_sev.get(s, 0) + 1
for s, n in sorted(by_sev.items()):
    print(f"    {s}: {n}")
for f in fitems[:5]:
    print(f"    [{f.get('severity')}] {f.get('title', '')[:60]}")

# ── 10. 生成报告 ─────────────────────────────────────────
say("生成报告")
# 端点是 /reports/generate，不是 /reports（后者只有 GET，POST 会 405）
code, rep = call("POST", f"/projects/{PID}/reports/generate", {
    "title": "端到端验证报告",
    "report_type": "pentest",
    "format": "docx",
}, TOKEN, timeout=120)
if code not in (200, 201):
    fail(f"生成报告失败 HTTP {code}", rep)
RID = rep.get("id")
print(f"  报告 ID: {RID}  状态: {rep.get('status')}")

# 生成是异步的（celery 任务），要轮询到 has_file 为真
print("  等待报告文件生成...")
has_file = False
for i in range(24):
    time.sleep(5)
    code, lst = call("GET", f"/projects/{PID}/reports", token=TOKEN, timeout=30)
    if code != 200:
        continue
    for r in (lst.get("items") or []):
        if r.get("id") == RID:
            has_file = bool(r.get("has_file"))
            print(f"  {i*5+5}s: has_file={has_file}")
            break
    if has_file:
        break

if not has_file:
    fail("报告生成超时（120s 内没产出文件）")

# ── 10b. 下载报告 ────────────────────────────────────────
say("下载报告验证")
import urllib.request as _ur
dl_url = f"{BASE}/projects/{PID}/reports/{RID}/download"
req = _ur.Request(dl_url)
req.add_header("Authorization", f"Bearer {TOKEN}")
try:
    with _ur.urlopen(req, timeout=60) as r:
        blob = r.read()
    print(f"  下载成功: {len(blob)} bytes")
    out = Path("/tmp/e2e_report.docx")
    out.write_bytes(blob)
    print(f"  已存: {out}")
    if len(blob) < 1000:
        fail(f"报告文件太小（{len(blob)} bytes），可能是空文档")
except Exception as e:
    fail(f"下载报告失败: {e}")

# ── 11. 汇总 ─────────────────────────────────────────────
say("结论")
print(f"  项目 {PID} / 任务 {SID} / 报告 {RID}")
print(f"  资产 {len(aitems)} 条，漏洞 {len(fitems)} 条")
if not aitems:
    print("\n  ⚠ 资产 0 条 —— 卷挂载或解析有问题")
elif not fitems:
    print("\n  ⚠ 漏洞 0 条 —— 目标可能真的没洞，也可能是解析问题")
else:
    print("\n  ✓ 端到端跑通")
