"""内置参数 fuzzing 引擎。

为什么是内置而不是 Docker 镜像：
  这个引擎就是几百行 HTTP 请求逻辑，backend 已经有 httpx，
  为它单独打一个镜像没有意义 —— 启动开销比扫描本身还大。

设计要点（每一条都是实测踩出来的）：
  1. 必须跳过 logout 链接，否则爬虫会把会话踢掉，后面全是登录页
  2. 表单的 submit 按钮不能过滤，很多应用用 isset($_GET['Submit']) 判断
     要不要执行查询，去掉等于没提交
  3. 认证态要么自动登录，要么在配置里给 Cookie；匿名扫描只能看到公开页
  4. 判定要保守：SQL 只看明确的语法错误关键字，XSS 只认未转义的原样反射，
     路径遍历只认 /etc/passwd 特征串 —— 宁可漏报也不制造误报
"""
import json
import logging
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import httpx

logger = logging.getLogger("engines.param_fuzz")

TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; RedScope/2.2; +https://github.com/jovian-zhibai/RedScope)"

SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query()",
    "sqlite3.operationalerror",
    "ora-00933",
    "microsoft ole db provider for sql server",
    "syntax error at or near",
    "sqlstate[",
]

PASSWD_SIGNS = ["root:x:0:0", "daemon:x:1:1", "nobody:x:", "/bin/bash"]

# 这些链接一旦被爬虫访问，会话就没了
SKIP_LINK = ("logout", "signout", "sign_out", "log_out", "exit", "quit", "delete")


def _collect_targets(base, client, max_pages=30):
    """收集「端点 → 参数名」映射。"""
    found = {}
    visited = set()

    def add(url, names):
        if not names:
            return
        p = urlparse(url)
        if not p.netloc:
            return
        key = f"{p.scheme}://{p.netloc}{p.path}"
        found.setdefault(key, set()).update(names)

    def scan(url):
        if url in visited or len(visited) > max_pages:
            return []
        visited.add(url)
        out = []
        try:
            r = client.get(url, timeout=TIMEOUT)
            if r.status_code >= 400:
                return []
            html, final = r.text, str(r.url)

            for m in re.finditer(r'href=["\']([^"\']*\?[^"\']+)["\']', html, re.I):
                t = urljoin(final, m.group(1))
                qs = parse_qs(urlparse(t).query)
                if qs:
                    add(t, list(qs.keys()))

            for fm in re.finditer(r"<form[^>]*>(.*?)</form>", html, re.I | re.S):
                body = fm.group(1)
                if re.search(r'method=["\']?post', body, re.I):
                    continue
                names = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', body, re.I)
                if not names:
                    continue
                am = re.search(r'action=["\']([^"\']*)["\']', body, re.I)
                add(urljoin(final, am.group(1) if am else final), names)

            for m in re.finditer(r'href=["\']([^"\'#]+)["\']', html, re.I):
                link = urljoin(final, m.group(1))
                if urlparse(link).netloc != urlparse(base).netloc:
                    continue
                if any(s in link.lower() for s in SKIP_LINK):
                    continue
                out.append(link)
        except Exception:
            pass
        return out

    for link in scan(base)[:max_pages]:
        scan(link)

    return {k: sorted(v) for k, v in found.items()}


def _probe(client, url, params):
    t0 = time.time()
    try:
        r = client.get(url, params=params, timeout=TIMEOUT)
        return r.status_code, r.text[:50000], int((time.time() - t0) * 1000)
    except Exception:
        return 0, "", 0


def run(targets, auth=None, out_path=None):
    """主入口。targets 是 URL 列表，auth 可为 {cookie:..., login:{url,user,pass}}。"""
    auth = auth or {}
    results = []
    headers = {"User-Agent": UA}
    if auth.get("cookie"):
        headers["Cookie"] = auth["cookie"]

    with httpx.Client(headers=headers, verify=False, follow_redirects=True) as client:
        # ── 自动登录 ──────────────────────────────
        if auth.get("login"):
            lg = auth["login"]
            try:
                r = client.get(lg.get("url", ""), timeout=TIMEOUT)
                m = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", r.text)
                data = {"username": lg.get("user", ""),
                        "password": lg.get("pass", ""),
                        "Login": "Login"}
                if m:
                    data["user_token"] = m.group(1)
                client.post(lg.get("url", ""), data=data, timeout=TIMEOUT)

                # 必须验证登录是否真的成功。
                # 凭据错、账号被锁、需要验证码时，服务端一律返回 200 + 登录页，
                # 不校验的话后面所有请求都打在登录页上，结果是「0 条发现」，
                # 看起来像目标很干净 —— 这是最误导人的失败形态。
                lu = urlparse(lg.get("url", ""))
                origin = f"{lu.scheme}://{lu.netloc}" if lu.netloc else ""
                if origin:
                    check = client.get(origin + "/index.php", timeout=TIMEOUT)
                    if "logout" not in check.text.lower():
                        logger.warning(
                            "[param-fuzz] 登录未生效（凭据错误或需要额外校验），"
                            "后续扫描只能覆盖匿名页面，结果会偏少"
                        )

                # DVWA 这类靶场把难度存在 session 里，登录后是默认档。
                # 如果目标显式给了 security，登录后立刻设置一次。
                sec = lg.get("security")
                if sec:
                    lu = urlparse(lg.get("url", ""))
                    origin = f"{lu.scheme}://{lu.netloc}" if lu.netloc else ""
                    if origin:
                        sr = client.get(origin + "/security.php", timeout=TIMEOUT)
                        sm = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", sr.text)
                        sdata = {"security": sec, "seclev_submit": "Submit"}
                        if sm:
                            sdata["user_token"] = sm.group(1)
                        client.post(origin + "/security.php", data=sdata, timeout=TIMEOUT)
            except Exception:
                pass

        for target in targets:
            base = target.rstrip("/")
            entry_map = _collect_targets(base, client)

            for url, params in entry_map.items():
                for param in params:
                    base_params = {p: "1" for p in params}
                    code0, body0, _ = _probe(client, url, base_params)
                    if code0 == 0:
                        continue

                    # SQL 注入
                    sp = dict(base_params)
                    sp[param] = "1'"
                    code1, body1, _ = _probe(client, url, sp)
                    low = body1.lower()
                    hit = next((e for e in SQL_ERRORS if e in low), "")
                    if hit:
                        results.append({
                            "title": f"SQL 注入 - {param} 参数",
                            "vuln_type": "sqli",
                            "severity": "high",
                            "description": f"参数 {param} 未做过滤，注入单引号后数据库返回语法错误",
                            "host": f"{url}?{urlencode(sp)}",
                            "evidence": {"param": param, "payload": "1'",
                                         "error": hit, "http_status": code1},
                            "confidence": "high",
                            "confidence_reason": "注入 ' 后返回明确 SQL 语法错误，证据强",
                        })

                    # 反射型 XSS
                    marker = "rscxf9"
                    payload = f"<script>alert('{marker}')</script>"
                    xp = dict(base_params)
                    xp[param] = payload
                    _, body2, _ = _probe(client, url, xp)
                    if payload in body2 and "&lt;script&gt;" not in body2:
                        results.append({
                            "title": f"反射型 XSS - {param} 参数",
                            "vuln_type": "xss",
                            "severity": "high",
                            "description": f"参数 {param} 的值未转义就输出到页面，可执行任意脚本",
                            "host": f"{url}?{urlencode(xp)}",
                            "evidence": {"param": param, "payload": payload,
                                         "reflected": True},
                            "confidence": "high",
                            "confidence_reason": "payload 原样未转义出现在响应里",
                        })

                    # 路径遍历
                    tp = dict(base_params)
                    tp[param] = "../../../../../../etc/passwd"
                    _, body3, _ = _probe(client, url, tp)
                    if any(s in body3 for s in PASSWD_SIGNS):
                        results.append({
                            "title": f"路径遍历 - {param} 参数",
                            "vuln_type": "lfi",
                            "severity": "high",
                            "description": f"参数 {param} 未限制路径，可读取服务器任意文件",
                            "host": f"{url}?{urlencode(tp)}",
                            "evidence": {"param": param,
                                         "payload": "../../../../../../etc/passwd",
                                         "file_read": True},
                            "confidence": "high",
                            "confidence_reason": "响应里出现 /etc/passwd 特征内容，实际读到了文件",
                        })

    if out_path:
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)

    return results


def parse(file_path, output_dir):
    """解析器：内置引擎的输出已经是标准格式，直接读。"""
    try:
        with open(file_path) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []
