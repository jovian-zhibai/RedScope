#!/usr/bin/env python3
"""基线核查 + 知识库实测（不依赖扫描镜像）。"""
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


def call(m, p, b=None, tok=None):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    t = tok or TOKEN
    if t:
        r.add_header("Authorization", "Bearer " + t)
    try:
        with urllib.request.urlopen(r, timeout=180) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)}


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
    c, b = call("POST", "/auth/login", {"username": "admin", "password": m.group(1)}, tok="")
    if c != 200 or "access_token" not in b:
        raise SystemExit(f"登录失败 HTTP {c}: {b}")
    TOKEN = b["access_token"]


def main():
    login()

    # ---------- 基线 ----------
    code, bl = call("GET", "/baseline/baselines")
    if not isinstance(bl, (dict, list)):
        bl = {}
    items = bl.get("items", bl if isinstance(bl, list) else [])
    check("基线列表", code == 200 and isinstance(items, list), f"HTTP {code} / {len(items)} 项")

    key = None
    if items:
        first = items[0]
        key = first.get("key") or first.get("baseline_key") or first.get("id")

    if key:
        code, detail = call("GET", f"/baseline/baselines/{key}")
        check("基线详情", code == 200, f"HTTP {code}")
        code, run = call("POST", f"/baseline/baselines/{key}/run", {
            "baseline_key": key, "target_host": "192.168.31.224",
            "ssh_user": "kali", "ssh_port": 22, "auth_method": "password",
        })
        check("基线执行", code == 200, f"HTTP {code} {str(run)[:100]}")
        if code == 200 and isinstance(run, dict):
            checks = run.get("checks") or run.get("results") or []
            check("基线有检查项", len(checks) > 0, f"{len(checks)} 项")

    # ---------- 知识库 ----------
    code, kn = call("GET", "/knowledge?limit=5")
    k_items = kn.get("items", kn if isinstance(kn, list) else [])
    check("知识库列表", code == 200 and isinstance(k_items, list), f"HTTP {code} / {len(k_items)} 条")

    stamp = int(time.time())
    code, created = call("POST", "/knowledge", {
        "title": f"实测知识条目 {stamp}",
        "vuln_type": "sqli",
        "severity": "high",
        "description": "SQL 注入的通用利用与修复要点",
        "solution": "参数化查询 + 最小权限",
        "references": ["https://owasp.org/www-community/attacks/SQL_Injection"],
    })
    check("知识条目创建", code in (200, 201), f"HTTP {code} {str(created)[:80]}")
    kid = created.get("id") if isinstance(created, dict) else None

    if kid:
        code, one = call("GET", f"/knowledge/{kid}")
        check("知识条目读取", code == 200, f"HTTP {code}")

    # 搜索
    code, sr = call("GET", "/knowledge?keyword=SQL")
    s_items = sr.get("items", []) if isinstance(sr, dict) else []
    check("知识库搜索", code == 200 and len(s_items) >= 1, f"{len(s_items)} 条命中")

    # ---------- 剧本 ----------
    code, pb = call("GET", "/playbooks")
    p_items = pb.get("items", pb if isinstance(pb, list) else [])
    check("剧本列表", code == 200 and isinstance(p_items, list), f"HTTP {code} / {len(p_items)} 个")

    print(f"\n{'='*46}\n通过 {PASS}/{PASS+FAIL}")
    if FAILED:
        print("失败: " + ", ".join(FAILED))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
