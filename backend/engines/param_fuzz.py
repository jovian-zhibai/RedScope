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
import os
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


def _collect_targets(base, client, max_pages=None, on_page=None):
    """收集「端点 → {method, params}」映射。

    GET 和 POST 都要收：现代应用大量参数走 POST（登录、搜索、提交），
    只测 GET 会漏掉一半以上的注入面。
    """
    if max_pages is None:
        # 默认 150 页。原来是 30，压测时发现 1000 页的站点 5 秒就「扫完」了 ——
        # 不是快，是只走了 30 个页面，后面的入口全没进过爬虫队列。
        # 真实系统入口页通常在前 30 页，但二级功能页往往在第 50~150 页之间。
        try:
            max_pages = int(os.environ.get("PARAM_FUZZ_MAX_PAGES", "150"))
        except Exception:
            max_pages = 150

    found = {}

    def add(url, names, method="get"):
        if not names:
            return
        p = urlparse(url)
        if not p.netloc:
            return
        key = f"{p.scheme}://{p.netloc}{p.path}"
        rec = found.setdefault(key, {"method": method, "params": set()})
        # 同一个 URL 既有 GET 又有 POST 时保留 POST（覆盖面更大）
        if method == "post":
            rec["method"] = "post"
        rec["params"].update(names)

    def scan(url):
        if url in visited or len(visited) > max_pages:
            return []
        visited.add(url)
        if on_page:
            try:
                on_page(len(visited), max_pages)
            except Exception:
                pass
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
                    add(t, list(qs.keys()), "get")

            for fm in re.finditer(r"<form[^>]*>(.*?)</form>", html, re.I | re.S):
                tag = fm.group(0)[:fm.group(0).find(">") + 1]
                body = fm.group(1)
                names = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', body, re.I)
                if not names:
                    continue
                method = "post" if re.search(r'method=["\']?post', tag, re.I) else "get"
                am = re.search(r'action=["\']([^"\']*)["\']', tag, re.I)
                add(urljoin(final, am.group(1) if am else final), names, method)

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

    # BFS 遍历，直到爬满 max_pages 或队列空。
    # 原来是「首屏 + 一层」，实测 1000 页的站点只走了 6 个页面就结束
    # （1 个首页 + 首页上的 5 个链接），5 秒「扫完」全是假象 ——
    # 真实系统的三级页、详情页、个人中心全在第二层以后。
    visited = set()
    queue = [base]
    while queue and len(visited) < max_pages:
        u = queue.pop(0)
        if u in visited:
            continue
        try:
            new_links = scan(u)
        except Exception:
            new_links = []
        # 队列上限设成 max_pages 的两倍，防止链接爆炸把内存吃光
        room = max_pages * 2 - len(queue)
        for link in new_links:
            if room <= 0:
                break
            if link not in visited:
                queue.append(link)
                room -= 1

    return {k: {"method": v["method"], "params": sorted(v["params"])}
            for k, v in found.items()}


def _probe(client, url, params, method="get"):
    t0 = time.time()
    try:
        if method == "post":
            r = client.post(url, data=params, timeout=TIMEOUT)
        else:
            r = client.get(url, params=params, timeout=TIMEOUT)
        return r.status_code, r.text[:50000], int((time.time() - t0) * 1000)
    except Exception:
        return 0, "", 0


def auto_login(client, base, pair, security=""):
    """用 user:pass 登录，并把 session 装进 client。
    返回是否成功。其他引擎（web-attacks 等）复用这份逻辑。
    """
    user, _, pwd = pair.partition(":")
    try:
        origin_u = urlparse(base)
        origin = f"{origin_u.scheme}://{origin_u.netloc}"
        login_url = origin + "/login.php"

        r = client.get(login_url, timeout=TIMEOUT)
        m = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", r.text)
        data = {"username": user, "password": pwd, "Login": "Login"}
        if m:
            data["user_token"] = m.group(1)
        client.post(login_url, data=data, timeout=TIMEOUT)

        # 验证登录是否真的成功。凭据错时服务端一律返回 200 + 登录页，
        # 不校验的话后面全部请求都打在登录页上，结果是「0 条发现」，
        # 看起来像目标很干净 —— 这是最误导人的失败形态。
        check = client.get(origin + "/index.php", timeout=TIMEOUT)
        ok = "logout" in check.text.lower()
        if not ok:
            logger.warning("[param-fuzz] 登录未生效（凭据错误或需要额外校验），"
                           "后续只能覆盖匿名页面")
            return False

        if security:
            sr = client.get(origin + "/security.php", timeout=TIMEOUT)
            sm = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", sr.text)
            sdata = {"security": security, "seclev_submit": "Submit"}
            if sm:
                sdata["user_token"] = sm.group(1)
            client.post(origin + "/security.php", data=sdata, timeout=TIMEOUT)
            # 必须回读确认。设完之后 DVWA 会在页面里把该档位标 selected，
            # 不校验的话「以为在 low 档扫、其实还在 impossible」——
            # 低档才有的漏洞全部测不出来，结果是一份干净的假报告。
            try:
                chk = client.get(origin + "/security.php", timeout=TIMEOUT)
                if f'value="{security}" selected' not in chk.text:
                    logger.warning(
                        f"[param-fuzz] 难度档位设置未生效（期望 {security}），"
                        f"后续检测按当前档位进行，部分漏洞可能测不到"
                    )
            except Exception:
                pass
        return True
    except Exception as e:
        logger.warning(f"[param-fuzz] 登录异常: {e}")
        return False


def run(targets, auth=None, out_path=None, progress_cb=None):
    """主入口。targets 是 URL 列表，auth 可为 {cookie:..., login:{url,user,pass}}。"""
    auth = auth or {}
    results = []
    headers = {"User-Agent": UA}
    if auth.get("cookie"):
        headers["Cookie"] = auth["cookie"]

    with httpx.Client(headers=headers, verify=False, follow_redirects=True) as client:
        # 出站限速：所有请求走令牌桶，默认 10 req/s 按主机计。
        # 不限制的话 dirsearch 的字典会全速打到客户系统上。
        from backend.core.scan_throttle import attach as _attach
        _attach(client)
        # 自动登录（逻辑抽成 auto_login，其他引擎复用）
        if auth.get("login"):
            lg = auth["login"]
            auto_login(client, targets[0] if targets else "",
                       f"{lg.get('user','')}:{lg.get('pass','')}",
                       lg.get("security", ""))

        # 进度分两段：爬虫占 0~40%，逐参数探测占 40~95%。
        # 实测 param-fuzz 有八成时间花在爬虫上，只按 target 回调的话
        # 界面十几分钟不动，客户以为卡死会去重启服务。
        _n_targets = max(len(targets), 1)

        def _emit(frac_in_target):
            """frac_in_target: 当前 target 内部的完成比例 0~1"""
            if not progress_cb:
                return
            try:
                overall = (_ti + max(0.0, min(1.0, frac_in_target))) / _n_targets
                progress_cb(overall * 100, 100)
            except Exception:
                pass

        for _ti, target in enumerate(targets):
            _emit(0.0)
            base = target.rstrip("/")
            entry_map = _collect_targets(
                base, client,
                on_page=lambda seen, cap: _emit(0.4 * min(seen / max(cap, 1), 1.0)),
            )

            _items = list(entry_map.items())
            for _ui, (url, info) in enumerate(_items):
                _emit(0.4 + 0.55 * (_ui / max(len(_items), 1)))
                params = info["params"]
                method = info["method"]
                for param in params:
                    base_params = {p: "1" for p in params}
                    code0, body0, _ = _probe(client, url, base_params, method)
                    if code0 == 0:
                        continue

                    # SQL 注入
                    sp = dict(base_params)
                    sp[param] = "1'"
                    code1, body1, _ = _probe(client, url, sp, method)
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
                    _, body2, _ = _probe(client, url, xp, method)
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
                    _, body3, _ = _probe(client, url, tp, method)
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