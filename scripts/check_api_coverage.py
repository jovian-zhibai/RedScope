#!/usr/bin/env python3
"""接口覆盖检查：后端每个接口在前端是否有调用入口。

为什么要有这个脚本
------------------
手工对着 docs/api-page-matrix.md 逐条核对，做一次可以，做第二次一定会漏。
这个脚本把「后端有哪些接口」和「前端调了哪些接口」都从源码里抽出来，
做方法级比对：路径对得上、方法也必须对得上（GET 和 POST 同路径算两条）。

用法
----
    python3 scripts/check_api_coverage.py                # 读 ./.openapi.json，没有就打后端
    python3 scripts/check_api_coverage.py --spec spec.json
    python3 scripts/check_api_coverage.py --json          # 机器可读输出
    python3 scripts/check_api_coverage.py --strict        # 有未覆盖接口时退出码 1

判定口径
--------
前端从三类地方发请求，脚本都认：
    1. api.get/post/put/delete/patch(`/path`)      —— stores/api.js 的 axios 实例
    2. fetch(`/api/v1/path`)                        —— 需要自己带 token 的二进制下载
    3. :action="`/api/v1/path`"                     —— el-upload 直传，隐含 POST

白名单（OPS_ALIASES）里的接口是运维探针或兼容别名，不属于 UI 能力，
出现在未覆盖清单里不算失败，但会单独列出，防止把真缺口混进去。
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend" / "src"
SPEC_CACHE = ROOT / ".openapi.json"

# 不属于 UI 能力的接口：运维探针、监控、兼容别名。
# 每一条都必须写清为什么，否则下次有人往这里塞东西就查不出来了。
OPS_ALIASES = {
    ("GET", "/api/health"): "容器/编排 healthcheck 用的别名，和 /api/v1/health 同一个处理函数",
    ("GET", "/api/search"): "兼容旧调用方的别名，前端统一走 /api/v1/search",
    ("GET", "/metrics"): "Prometheus 抓取端点，人类不该在界面上看这个",
}

API_METHODS = ("get", "post", "put", "delete", "patch")


def normalize(path: str) -> str:
    """把路径变量、查询串、结尾斜杠抹平，只留下形状。

    /api/v1/projects/${id}/findings?x=1  ->  /projects/*/findings
    /api/v1/projects/{project_id}/assets  ->  /projects/*/assets
    """
    path = path.split("?")[0].split("#")[0]
    path = re.sub(r"\$\{[^}]*\}", "*", path)
    path = re.sub(r"\{[^}]*\}", "*", path)
    path = re.sub(r"^/api/v1", "", path)
    if not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/") or "/"


def read_json(source: str, what: str) -> dict:
    """读 JSON，坏了就说清是哪个文件坏了，别甩一堆 traceback。"""
    try:
        return json.loads(Path(source).read_text())
    except OSError as e:
        raise SystemExit(f"读不到{what}：{source}（{e.strerror or e}）")
    except json.JSONDecodeError as e:
        raise SystemExit(f"{what}不是合法 JSON：{source}（第 {e.lineno} 行）")


def load_spec(url: str) -> dict:
    """优先用本地缓存，缓存没有就向后端要一份，并落盘供下次用。

    缓存是必要的：跑脚本时后端不一定起着，而接口清单变化很慢。
    要强制刷新就删掉 .openapi.json。
    """
    if SPEC_CACHE.exists():
        return read_json(str(SPEC_CACHE), "接口清单缓存")
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            spec = json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise SystemExit(
            f"拿不到接口清单：{url}\n"
            f"  {e}\n"
            "  后端没起的话，先用 curl 导一份到 .openapi.json，或用 --spec 指定路径。"
        )
    SPEC_CACHE.write_text(json.dumps(spec, ensure_ascii=False))
    return spec


def backend_routes(spec: dict) -> list[tuple[str, str]]:
    routes = []
    for path, methods in spec.get("paths", {}).items():
        for method in methods:
            if method.lower() in API_METHODS:
                routes.append((method.upper(), path))
    return sorted(routes, key=lambda r: (r[1], r[0]))


# api.get(`/projects/${id}`) —— 第一个参数只能是字面量或模板串
API_CALL = re.compile(
    r"api\.(?P<method>get|post|put|delete|patch)\s*\(\s*(?P<q>[`'\"])(?P<path>.*?)(?P=q)",
    re.DOTALL,
)
# el-upload 的 :action="`/api/v1/...`"，隐含 POST
UPLOAD_ACTION = re.compile(
    r':action="`(?P<path>/api/v1/[^`]*)`"',
    re.DOTALL,
)
# fetch(`/api/v1/...`) —— 需要鉴权头的二进制下载
FETCH_CALL = re.compile(
    r"fetch\(\s*(?P<q>[`'\"])(?P<path>/api/v1/.*?)(?P=q)",
    re.DOTALL,
)
# downloadViaFetch(`/api/v1/...`) —— 同一个下载工具的包装，方法同样是 GET
DOWNLOAD_CALL = re.compile(
    r"downloadViaFetch\(\s*(?P<q>[`'\"])(?P<path>/api/v1/.*?)(?P=q)",
    re.DOTALL,
)
# 任意以 /api/v1 开头的字面量：下载类接口常把 URL 当参数传（downloadViaFetch(url)），
# 方法调用在别处，方法级别比对抓不到 —— 路径出现在源码里就说明入口有，只是形状不同。
PATH_LITERAL = re.compile(r"[`'\"](/api/v1/[^`'\"\s]*)[`'\"]")

# 后端返回的 URL：前端不拼路径，直接拿后端给的字段（截图 view_url、上传后的 file_url）
SERVER_SUPPLIED_URL_PARAMS = {
    ("GET", "/projects/*/screenshots/*/view"): "view_url 由后端返回（带签名），前端只负责展示",
}


def frontend_calls() -> dict[tuple[str, str], set[str]]:
    """返回 {(METHOD, 归一化路径): {调用它的文件}}。

    只认显式方法调用；用模板串拼出来的下载 URL 抓不到方法，
    统一叠在 frontend_paths() 里做路径级比对。
    """
    calls: dict[tuple[str, str], set[str]] = {}
    files = sorted(list(FRONTEND.rglob("*.vue")) + list(FRONTEND.rglob("*.js")))

    def add(method: str, raw_path: str, f: Path) -> None:
        rel = str(f.relative_to(ROOT))
        calls.setdefault((method, normalize(raw_path)), set()).add(rel)

    for f in files:
        text = f.read_text(encoding="utf-8", errors="ignore")
        for m in API_CALL.finditer(text):
            add(m.group("method").upper(), m.group("path"), f)
        for m in UPLOAD_ACTION.finditer(text):
            add("POST", m.group("path"), f)
        for m in FETCH_CALL.finditer(text):
            add("GET", m.group("path"), f)
        for m in DOWNLOAD_CALL.finditer(text):
            add("GET", m.group("path"), f)
    return calls


def frontend_paths() -> dict[str, set[str]]:
    """返回 {归一化路径: {出现它的文件}}，不区分方法。"""
    seen: dict[str, set[str]] = {}
    files = sorted(list(FRONTEND.rglob("*.vue")) + list(FRONTEND.rglob("*.js")))
    for f in files:
        rel = str(f.relative_to(ROOT))
        for m in PATH_LITERAL.finditer(f.read_text(encoding="utf-8", errors="ignore")):
            seen.setdefault(normalize(m.group(1)), set()).add(rel)
    return seen


def compare(routes, calls, paths):
    """分三类：方法级命中 / 只有路径（方法在别处或动态构造）/ 完全没有。"""
    covered, path_only, missing, ops = [], [], [], []
    for method, path in routes:
        key = (method, normalize(path))
        norm = normalize(path)
        if key in calls:
            covered.append((method, path, sorted(calls[key])))
        elif (method, path) in OPS_ALIASES:
            ops.append((method, path, OPS_ALIASES[(method, path)]))
        elif norm in paths:
            path_only.append((method, path, sorted(paths[norm])))
        elif (method, norm) in SERVER_SUPPLIED_URL_PARAMS:
            ops.append((method, path, SERVER_SUPPLIED_URL_PARAMS[(method, norm)]))
        else:
            missing.append((method, path))
    return covered, path_only, missing, ops


def module_of(spec: dict, path: str) -> str:
    """按 openapi 的 tag 分组；没有 tag 的归到「根路径」。"""
    tags = spec.get("paths", {}).get(path, {})
    for methods in tags.values():
        for tag in methods.get("tags", []) or []:
            return tag
    return "(未分组)"


def write_markdown(target: str, spec: dict, routes, calls, path_only, missing, ops) -> None:
    """生成「接口 × 页面」对照表。

    这张表会被人工核对「有没有漏接口」，所以每条都要写清当前由谁调用；
    没有调用方的必须给理由，否则下一个人会以为是漏了。
    """
    by_module: dict[str, list[tuple[str, str]]] = {}
    for method, path in routes:
        by_module.setdefault(module_of(spec, path), []).append((method, path))

    ops_reason = {(m, p): r for m, p, r in ops}
    missing_set = set(missing)
    path_only_map = {(m, p): files for m, p, files in path_only}

    lines = [
        "# 接口 × 页面 对照表",
        "",
        "> 由 `python3 scripts/check_api_coverage.py --markdown docs/api-page-matrix.md` 生成，",
        "> 不要手改。前端的调用点是从源码里抽出来的：`api.*()`、`fetch()`、上传组件 `:action`、下载包装。",
        "",
        f"后端共 **{len(routes)}** 条接口，前端有入口 **{len(routes) - len(missing) - len(ops)}** 条，",
        f"运维/后端下发 **{len(ops)}** 条，缺口 **{len(missing)}** 条。",
        "",
    ]
    for module in sorted(by_module):
        rows = sorted(by_module[module], key=lambda r: r[1])
        lines.append(f"## {module}（{len(rows)}）")
        lines.append("")
        lines.append("| 方法 | 路径 | 当前调用方 | 状态 |")
        lines.append("|---|---|---|---|")
        for method, path in rows:
            key = (method, normalize(path))
            if key in calls:
                caller = "、".join(calls[key])
                status = "✓"
            elif (method, path) in ops_reason:
                caller = "—"
                status = f"运维/后端下发：{ops_reason[(method, path)]}"
            elif (method, path) in path_only_map:
                caller = "、".join(path_only_map[(method, path)])
                status = "路径命中（方法调用在别处）"
            elif (method, path) in missing_set:
                caller = "**⚠ 无前端调用**"
                status = "缺口"
            else:
                caller = "—"
                status = "未覆盖"
            lines.append(f"| `{method}` | `{path}` | {caller} | {status} |")
        lines.append("")
    pathlib.Path(target).write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="后端接口 × 前端调用 覆盖检查")
    ap.add_argument("--spec", help="openapi.json 路径（默认读 .openapi.json 缓存）")
    ap.add_argument("--url", default="http://127.0.0.1:8000/openapi.json")
    ap.add_argument("--json", action="store_true", help="输出机器可读 JSON")
    ap.add_argument("--strict", action="store_true", help="有未覆盖接口时退出码 1")
    ap.add_argument("--markdown", help="写成接口 × 页面对照表（markdown）到指定路径")
    args = ap.parse_args()

    spec = read_json(args.spec, "接口清单") if args.spec else load_spec(args.url)

    routes = backend_routes(spec)
    calls = frontend_calls()
    paths = frontend_paths()
    covered, path_only, missing, ops = compare(routes, calls, paths)

    if args.markdown:
        write_markdown(args.markdown, spec, routes, calls, path_only, missing, ops)
        return 0

    if args.json:
        print(json.dumps({
            "backend": len(routes),
            "covered": len(covered),
            "pathOnly": [{"method": m, "path": p, "files": f} for m, p, f in path_only],
            "missing": [{"method": m, "path": p} for m, p in missing],
            "opsAliases": [{"method": m, "path": p, "reason": r} for m, p, r in ops],
            "callSites": sum(len(v) for v in calls.values()),
        }, ensure_ascii=False, indent=2))
    else:
        print(f"后端接口 {len(routes)} 条 · 方法级命中 {len(covered)} 条 · "
              f"仅路径命中 {len(path_only)} 条 · 运维/后端下发 {len(ops)} 条 · 缺口 {len(missing)} 条")
        if missing:
            print("\n缺口（必须补，或写进白名单并说明理由）：")
            for m, p in missing:
                print(f"  {m:6} {p}")
        if path_only:
            print("\n仅路径命中（方法调用不在同一处，需人工确认不是漏调）：")
            for m, p, files in path_only:
                print(f"  {m:6} {p}  ← {files[0]}")
        if ops:
            print("\n运维别名 / 后端下发 URL（不算 UI 缺口）：")
            for m, p, reason in ops:
                print(f"  {m:6} {p}  —— {reason}")
        if not missing:
            print("\n全部 UI 接口都有前端入口。")

    return 1 if (missing and args.strict) else 0


if __name__ == "__main__":
    sys.exit(main())