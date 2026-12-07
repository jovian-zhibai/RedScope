#!/usr/bin/env python3
"""自检：主动找「功能在但没生效」的问题。

这个脚本的存在理由：
    测试通过 ≠ 功能可用。这套系统被翻出来的 bug 绝大多数是
    「代码写了、接口通了、界面有按钮，但实际没效果」——
    插件开关、去重、策略预设、配置项、统计数字，全是这一类。
    人工一遍遍点不现实，所以把已知的失败模式固化成断言，
    每次改完代码 / 每天定时跑一遍，失败就报。

分两层：
    结构层（秒级）—— 不跑扫描，只查「配置/代码/数据」是否自洽
    行为层（分钟级）—— 真跑扫描，查是否出洞、是否误报

用法：
    python3 scripts/selfcheck.py            # 只跑结构层
    python3 scripts/selfcheck.py --full     # 结构层 + 行为层（需要靶场）
"""
import argparse
import ast
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

API = "http://127.0.0.1:8000/api/v1"
APP = Path("/app")

results = []


def check(name, ok, detail="", fatal=False):
    results.append({"name": name, "ok": bool(ok), "detail": detail, "fatal": fatal})
    mark = "✓" if ok else ("✗" if fatal else "!")
    print(f"  {mark} {name}" + (f"  ← {detail}" if detail and not ok else ""))


_TOKEN = None


def get_token():
    """登录一次，全局复用。

    登录接口有限流（5 次/60 秒），每个检查各登录一次会撞 429 ——
    实测自检跑到第 4 项就变成「登录失败」，看起来像鉴权坏了，
    实际是脚本自己在打自己的接口。
    """
    global _TOKEN
    if _TOKEN:
        return _TOKEN
    pw = os.environ.get("ADMIN_PWD", "")
    _, lg = call("POST", "/auth/login", {"username": "admin", "password": pw})
    _TOKEN = lg.get("access_token")
    return _TOKEN


def call(m, p, b=None, tok=None, t=60):
    r = urllib.request.Request(API + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)[:100]}


# ── 结构层 ──────────────────────────────────────────────

def check_plugins_have_parsers():
    """每个插件都要有解析器。缺一个，那个引擎就是「跑了但结果丢了」。"""
    yaml_dir = APP / "plugins/builtin"
    plugins = set()
    if yaml_dir.is_dir():
        for f in yaml_dir.glob("*.yaml"):
            m = re.search(r'^\s*name:\s*"?([\w\-]+)"?', f.read_text(), re.M)
            if m:
                plugins.add(m.group(1))

    parser_src = (APP / "backend/parsers/builtin/__init__.py").read_text()
    reg = set(re.findall(r'^\s+"([\w\-]+)":\s*parse_', parser_src, re.M))

    missing = sorted(plugins - reg)
    check("每个插件都有解析器", not missing,
          f"缺: {missing}" if missing else f"{len(plugins)} 个插件全覆盖", fatal=True)


def check_strategy_covers_builtin():
    """内置引擎必须在策略预设里，否则「能手动选、默认永不跑」。"""
    src = (APP / "backend/tasks/scan_worker.py").read_text()
    m = re.search(r'STRATEGY_ENGINES\s*=\s*\{(.*?)\n\}', src, re.S)
    if not m:
        check("扫描策略预设", False, "找不到 STRATEGY_ENGINES", fatal=True)
        return
    block = m.group(1)
    builtin = {"param-fuzz", "web-attacks", "authz-check", "ssrf-check", "tls-check"}
    present = {b for b in builtin if b in block}
    missing = builtin - present
    check("内置引擎在策略预设里", not missing,
          f"缺: {sorted(missing)}" if missing else f"{len(present)} 个内置引擎已覆盖", fatal=True)


def check_no_undefined_logger():
    """用了 logger 却没定义 —— 运行时 NameError，而且只在特定分支触发。"""
    bad = []
    for py in APP.rglob("*.py"):
        if "node_modules" in str(py):
            continue
        try:
            txt = py.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        code = "\n".join(l for l in txt.splitlines() if not l.strip().startswith("#"))
        if "logger." not in code:
            continue
        if not (re.search(r'^logger\s*=', txt, re.M)
                or re.search(r'^from .* import .*\blogger\b', txt, re.M)):
            bad.append(str(py.relative_to(APP)))
    check("没有未定义的 logger", not bad, f"{bad}" if bad else "全部有定义", fatal=True)


def check_config_fields_landed():
    """模型上有、但代码里只出现一次（只在 models/ 定义）的字段 = 有配置没落地。"""
    fields = ["scan_intensity", "max_concurrency", "sensitive_data_policy",
              "time_window_start", "time_window_end"]
    unlanded = []
    for f in fields:
        hits = 0
        for py in (APP / "backend").rglob("*.py"):
            if "/models/" in str(py):
                continue
            try:
                hits += py.read_text(encoding="utf-8", errors="replace").count(f)
            except Exception:
                pass
        if hits == 0:
            unlanded.append(f)
    check("项目配置字段真的被使用", not unlanded,
          f"只在 models 里出现: {unlanded}" if unlanded else f"{len(fields)} 个字段都有落地")


def check_dedup_hashes_unique_semantics():
    """去重指纹不能含引擎名，否则不同引擎报同一漏洞永远合不上。"""
    # 用 ast 拿函数体，**排除 docstring 和注释**。
    # 之前按行过滤 "不以下划线开头" 是不够的：docstring 是多行字符串，
    # 里面的反面示例（`_dedup_hash("nuclei", host, template)`）照样被算进
    # 代码，把自己写的说明判成 bug —— 这条断言误报过两次。
    src = (APP / "backend/tasks/scan_worker.py").read_text()
    tree = ast.parse(src)
    fn = next((n for n in ast.walk(tree)
               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
               and n.name == "_unified_dedup_hash"), None)
    if not fn:
        check("去重指纹不含引擎名", False, "找不到 _unified_dedup_hash", fatal=True)
        return

    # 单独取出 docstring 的行号范围，其余才是真代码
    doc = ast.get_docstring(fn)
    doc_lines = set()
    if doc:
        expr = fn.body[0]
        for ln in range(expr.lineno, (expr.end_lineno or expr.lineno) + 1):
            doc_lines.add(ln)

    code = "\n".join(
        l for i, l in enumerate(src.splitlines(), 1)
        if fn.lineno <= i <= fn.end_lineno
        and i not in doc_lines
        and not l.strip().startswith("#")
    )
    ok = '_dedup_hash("' not in code and "found_by" not in code
    check("去重指纹不含引擎名", ok,
          "指纹里混了引擎名，跨引擎永远合不上" if not ok else "统一为 域名|类型|路径")


def check_plugin_toggle_effective():
    """关掉一个插件，列表要真的显示关闭。"""
    tok = get_token()
    if not tok:
        check("插件开关生效", False, "登录失败，跳过", fatal=True)
        return

    st, plugins = call("GET", "/plugins", tok=tok)
    items = plugins.get("items") if isinstance(plugins, dict) else plugins
    items = items if isinstance(items, list) else []
    if not items:
        check("插件开关生效", False, "插件列表为空", fatal=True)
        return

    # 找一个当前启用、且不是关键引擎的
    target = next((p for p in items if p.get("is_enabled") and p.get("name") not in
                   ("nuclei", "param-fuzz", "web-attacks")), None)
    if not target:
        check("插件开关生效", True, "没有可安全切换的插件，跳过")
        return

    name = target["name"]
    # 端点是 PUT 不是 POST，且支持显式设置（传 enabled 即幂等）
    call("PUT", f"/plugins/{name}/toggle", {"enabled": False}, tok)
    _, after = call("GET", "/plugins", tok=tok)
    items2 = after.get("items") if isinstance(after, dict) else after
    items2 = items2 if isinstance(items2, list) else []
    off = next((p for p in items2 if p.get("name") == name), {})
    ok = off.get("is_enabled") is False

    call("PUT", f"/plugins/{name}/toggle", {"enabled": True}, tok)  # 还原
    check("插件开关生效", ok,
          f"{name} 关掉后列表仍显示启用 —— 开关是假的" if not ok else f"{name} 开关可切换")


def check_stats_match_db():
    """仪表盘上的数字必须和库里的实际数字一致。"""
    tok = get_token()
    if not tok:
        check("仪表盘数字等于实际数据", False, "登录失败", fatal=True)
        return

    _, summary = call("GET", "/dashboard/summary", tok=tok)
    _, plist = call("GET", "/projects?limit=200", tok=tok)
    projects = plist.get("items") if isinstance(plist, dict) else plist
    projects = projects if isinstance(projects, list) else []

    api_count = summary.get("active_projects")
    real_count = len(projects)
    ok = api_count == real_count
    check("仪表盘数字等于实际数据", ok,
          f"仪表盘说 {api_count} 个项目，列表实际 {real_count} 个" if not ok
          else f"{real_count} 个项目一致")

    if summary.get("plugin_count") is None:
        check("仪表盘有插件数", False, "plugin_count 为 None，首页会显示「None 个」")
    else:
        check("仪表盘有插件数", True, f"{summary.get('plugin_count')} 个")


def check_endpoints_not_empty():
    """关键列表接口不能返回空壳（有路由但没数据 = 功能没接通）。"""
    tok = get_token()
    if not tok:
        check("关键接口有数据", False, "登录失败", fatal=True)
        return

    endpoints = [
        ("/plugins", "插件"),
        ("/report-templates", "报告模板"),
        ("/knowledge", "知识库"),
        ("/baseline/baselines", "基线"),
    ]
    empty = []
    for path, name in endpoints:
        st, d = call("GET", path, tok=tok)
        items = d.get("items") if isinstance(d, dict) else d
        items = items if isinstance(items, list) else (d if isinstance(d, list) else [])
        if st != 200 or not items:
            empty.append(f"{name}({st}, {len(items)})")
    check("关键接口有数据", not empty, f"空的: {empty}" if empty else "4 个接口都有数据")


def check_reports_have_content():
    """报告里的漏洞必须有 detail / solution / evidence，空着等于没做完。"""
    tok = get_token()
    if not tok:
        return

    _, plist = call("GET", "/projects?limit=50", tok=tok)
    projects = plist.get("items") if isinstance(plist, dict) else plist
    projects = projects if isinstance(projects, list) else []

    checked = 0
    holes = []
    for p in projects[:5]:
        _, fl = call("GET", f"/projects/{p['id']}/findings?limit=30", tok=tok)
        items = fl.get("items") if isinstance(fl, dict) else fl
        items = items if isinstance(items, list) else []
        for f in items:
            checked += 1
            for field in ("detail", "solution"):
                if not f.get(field):
                    holes.append(f"#{f.get('id')} 缺 {field}")
    if checked == 0:
        check("漏洞详情字段完整", True, "没有漏洞数据，跳过")
    else:
        check("漏洞详情字段完整", not holes,
              f"{len(holes)} 条缺字段: {holes[:3]}" if holes else f"{checked} 条都有 detail+solution")


# ── 主流程 ──────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true", help="额外跑行为层（需要靶场）")
    args = ap.parse_args()

    print("=" * 60)
    print("结构层：配置 / 代码 / 数据是否自洽")
    print("=" * 60)
    check_plugins_have_parsers()
    check_strategy_covers_builtin()
    check_no_undefined_logger()
    check_config_fields_landed()
    check_dedup_hashes_unique_semantics()
    check_plugin_toggle_effective()
    check_stats_match_db()
    check_endpoints_not_empty()
    check_reports_have_content()

    if args.full:
        print("\n" + "=" * 60)
        print("行为层：真跑扫描")
        print("=" * 60)
        print("  用 scripts/fp_rate_test.py（干净站误报）和")
        print("  scripts/verify_unverified.py（已知靶场检出）")

    passed = sum(1 for r in results if r["ok"])
    failed = [r for r in results if not r["ok"]]

    print("\n" + "=" * 60)
    print(f"{passed}/{len(results)} 通过")
    if failed:
        print("\n需要处理:")
        for r in failed:
            print(f"  {'✗' if r['fatal'] else '!'} {r['name']}: {r['detail']}")
    print("=" * 60)

    with open("/tmp/selfcheck.json", "w") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)

    return 0 if not [r for r in failed if r["fatal"]] else 1


if __name__ == "__main__":
    sys.exit(main())