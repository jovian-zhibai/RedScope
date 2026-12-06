#!/usr/bin/env python3
"""参数 fuzzing：找「带参数的 URL」后面的漏洞。

为什么需要这个：
现有的 11 个引擎都只打「路径」，不打「参数」。
Pikachu 靶场 12 类漏洞里，有 8 类藏在 ?name=1 这种参数后面，
不注入 payload 就永远发现不了 —— 实测检出率 0/12。

做法（轻量版，不引入新镜像）：
  1. 从首页和 dirsearch 找到的路径里，提取 <a href> 和 <form> 的带参 URL
  2. 对每个参数注三类 payload：
       '        → SQL 注入（看是否报错）
       <script> → XSS（看是否原样反射）
       ../../etc/passwd → 路径遍历
  3. 与基线响应比对，判断是否异常

判断规则（保守，宁可漏也不误报）：
  SQL:   基线 200 → 注入后 500 或响应体出现 SQL 报错关键字
  XSS:   payload 原样出现在响应体里且没有被 HTML 转义
  遍历:  响应体出现 "root:x:" 这类 /etc/passwd 特征

用法：
    python3 scripts/param_fuzz.py http://192.168.31.248:8081
"""
import re
import sys
import time
from urllib.parse import urlencode, urljoin, urlparse, parse_qs

import httpx

TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; RedScope/2.1; +https://github.com/jovian-zhibai/RedScope)"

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
]

PASSWD_SIGNS = ["root:x:0:0", "daemon:x:1:1", "/bin/bash", "nobody:x:"]


def harvest_params(base: str, client: httpx.Client) -> dict[str, list[str]]:
    """收集可测的「端点 + 参数」组合。

    两种来源都要抓：
      1. href 里已经带 ?a=1 的链接（爬虫式）
      2. 页面里的 GET 表单 —— Pikachu 这类应用首页给的是
         vul/sqli/sqli_str.php 这种不带参的入口，参数藏在表单 input 里，
         只找 ? 会一条都找不到（实测就是这个原因）

    页面之间还要顺着链接走一层，否则只会看到首页的菜单。
    """
    found: dict[str, set[str]] = {}
    visited: set[str] = set()

    def add(url: str, params: list[str]):
        if not params:
            return
        p = urlparse(url)
        if not p.netloc:
            return
        key = f"{p.scheme}://{p.netloc}{p.path}"
        found.setdefault(key, set()).update(params)

    def scan_page(url: str) -> list[str]:
        """返回这个页面上发现的站内链接"""
        if url in visited:
            return []
        visited.add(url)
        links = []
        try:
            r = client.get(url, timeout=TIMEOUT)
            if r.status_code >= 400:
                return []
            html = r.text
            final = str(r.url)

            # ① 已经带参数的链接
            for m in re.finditer(r'href=["\']([^"\']*\?[^"\']+)["\']', html, re.I):
                target = urljoin(final, m.group(1))
                tp = urlparse(target)
                qs = parse_qs(tp.query)
                if qs:
                    add(target, list(qs.keys()))

            # ② GET 表单：action 里没参数，参数在 input name 上
            for fm in re.finditer(r"<form[^>]*>(.*?)</form>", html, re.I | re.S):
                form_html = fm.group(1)
                if re.search(r'method=["\']?post', form_html, re.I):
                    continue
                names = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', form_html, re.I)
                # 不要过滤 submit / button 这类按钮 —— 很多应用用
                # isset($_GET['Submit']) 判断要不要执行查询，去掉它
                # 后端直接走「没提交」分支，注入什么都不会有反应。
                # 实测 DVWA sqli 就是这样：带 Submit 才报 SQL 错。
                if not names:
                    continue
                action_m = re.search(r'action=["\']([^"\']*)["\']', form_html, re.I)
                action = urljoin(final, action_m.group(1) if action_m else final)
                add(action, names)

            # ③ 站内链接，留着下一层再爬
            # 必须跳过登出链接：爬虫一旦点到 logout，会话就没了，
            # 后面所有请求都会拿到登录页，注入测试全部失效。
            # 实测 DVWA 就是这样 —— 采集完 session 已死，主流程 0 条发现。
            SKIP = ("logout", "signout", "sign_out", "log_out", "exit", "quit")
            for m in re.finditer(r'href=["\']([^"\'#]+)["\']', html, re.I):
                link = urljoin(final, m.group(1))
                if urlparse(link).netloc != urlparse(base).netloc:
                    continue
                if any(s in link.lower() for s in SKIP):
                    continue
                links.append(link)
        except Exception:
            pass
        return links

    # 首页 + 一层跟进（Pikachu 的漏洞页在第二层）
    first = scan_page(base)
    for link in first[:40]:
        scan_page(link)

    return {k: sorted(v) for k, v in found.items()}


def probe(client: httpx.Client, url: str, params: dict) -> tuple[int, str, int]:
    """返回 (状态码, 响应体前 50KB, 耗时ms)"""
    t0 = time.time()
    try:
        r = client.get(url, params=params, timeout=TIMEOUT)
        return r.status_code, r.text[:50000], int((time.time() - t0) * 1000)
    except Exception:
        return 0, "", 0


def auto_login(client: httpx.Client, base: str, pair: str, security: str = "") -> bool:
    """用 user:pass 登录，把 session 装进 client 的 cookie jar。"""
    import re as _re
    user, _, pwd = pair.partition(":")
    try:
        # 拿 CSRF token：DVWA 用单引号，也有应用用双引号，两种都试
        r = client.get(base + "/login.php", timeout=TIMEOUT)
        m = _re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", r.text)
        token = m.group(1) if m else ""

        data = {"username": user, "password": pwd, "Login": "Login"}
        if token:
            data["user_token"] = token
        client.post(base + "/login.php", data=data, timeout=TIMEOUT)

        # 验证：能拿到登出链接就说明成功
        check = client.get(base + "/index.php", timeout=TIMEOUT)
        ok = "logout" in check.text.lower()
        print(f"认证: 自动登录 {'成功' if ok else '失败'} ({user})")

        # DVWA 这类靶场会把安全等级存在 session 里，
        # 重新登录就等于重置回 impossible —— 那样所有漏洞都被修补，
        # 扫描结果会变成 0 条，看起来像「没漏洞」，实际是难度设错了。
        if ok and security:
            sr = client.get(base + "/security.php", timeout=TIMEOUT)
            sm = _re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", sr.text)
            sdata = {"security": security, "seclev_submit": "Submit"}
            if sm:
                sdata["user_token"] = sm.group(1)
            client.post(base + "/security.php", data=sdata, timeout=TIMEOUT)
            verify = client.get(base + "/security.php", timeout=TIMEOUT)
            applied = f'value="{security}" selected' in verify.text
            print(f"安全等级: {'已设为 ' + security if applied else '设置失败'}")
        return ok
    except Exception as e:
        print(f"认证: 自动登录异常 {e}")
        return False


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    base = sys.argv[1].rstrip("/")

    # 认证有两种给法：
    #   --cookie "PHPSESSID=x; security=low"  直接用现成会话
    #   --login admin:password               脚本自己登（推荐）
    # DVWA 这类应用的 session 存活很短，手动传的 cookie 经常在扫描中途
    # 就失效了 —— 表现是「扫完 0 条发现」，很难察觉。自动登录能避免。
    cookie = ""
    if "--cookie" in sys.argv:
        cookie = sys.argv[sys.argv.index("--cookie") + 1]

    login_pair = ""
    if "--login" in sys.argv:
        login_pair = sys.argv[sys.argv.index("--login") + 1]

    security = ""
    if "--security" in sys.argv:
        security = sys.argv[sys.argv.index("--security") + 1]

    print(f"目标: {base}")

    headers = {"User-Agent": UA}
    if cookie:
        headers["Cookie"] = cookie
        print(f"认证: 使用传入的 Cookie（{cookie[:30]}...）")
    print("=" * 62)

    with httpx.Client(headers=headers, verify=False,
                      follow_redirects=True) as client:
        if login_pair:
            if not auto_login(client, base, login_pair, security):
                print("登录失败，后续扫描可能只覆盖匿名可见的部分")

        print("[1] 收集带参数的入口...")
        targets = harvest_params(base, client)
        if not targets:
            print("    没找到带参数的 URL，无法做参数 fuzzing")
            print("    （这本身是个发现：目标没有可测的 GET 参数）")
            return 0

        total_params = sum(len(v) for v in targets.values())
        print(f"    {len(targets)} 个端点，{total_params} 个参数")
        for k, v in list(targets.items())[:10]:
            print(f"      {k}  ->  {', '.join(v)}")

        findings = []

        print("\n[2] 注入测试...")
        for url, params in targets.items():
            for param in params:
                base_params = {p: "1" for p in params}
                code0, body0, _ = probe(client, url, base_params)
                if code0 == 0:
                    continue

                # ── SQL 注入 ──────────────────────
                sqli_params = dict(base_params)
                sqli_params[param] = "1'"
                code1, body1, _ = probe(client, url, sqli_params)
                low = body1.lower()
                hit = next((e for e in SQL_ERRORS if e in low), "")
                if hit or (code1 == 500 and code0 == 200 and len(body1) != len(body0)):
                    findings.append({
                        "type": "SQL 注入（疑似）",
                        "url": f"{url}?{urlencode(sqli_params)}",
                        "param": param,
                        "confidence": "high" if hit else "low",
                        "evidence": f"注入 ' 后：HTTP {code0}->{code1}，"
                                    + (f"响应出现「{hit}」" if hit else "状态码 500"),
                    })

                # ── XSS ───────────────────────────
                marker = "rscxf9"
                xss_payload = f"<script>alert('{marker}')</script>"
                xss_params = dict(base_params)
                xss_params[param] = xss_payload
                code2, body2, _ = probe(client, url, xss_params)
                # 原样返回且未被转义才算
                if xss_payload in body2 and "&lt;script&gt;" not in body2:
                    findings.append({
                        "type": "XSS（反射型）",
                        "url": f"{url}?{urlencode(xss_params)}",
                        "param": param,
                        "confidence": "high",
                        "evidence": "payload 未转义原样出现在响应里",
                    })

                # ── 路径遍历 ──────────────────────
                trav_params = dict(base_params)
                trav_params[param] = "../../../../../../etc/passwd"
                code3, body3, _ = probe(client, url, trav_params)
                if any(s in body3 for s in PASSWD_SIGNS):
                    findings.append({
                        "type": "路径遍历（疑似）",
                        "url": f"{url}?{urlencode(trav_params)}",
                        "param": param,
                        "confidence": "high",
                        "evidence": "响应里出现 /etc/passwd 特征内容",
                    })

        print(f"\n[3] 结果")
        print("=" * 62)
        if not findings:
            print("  没发现可确认的注入点。")
            print("  注意：这不代表没有漏洞 —— 盲注、二次注入、")
            print("  需要登录态的参数都测不到。")
        else:
            for f in findings:
                print(f"\n  [{f['confidence']}] {f['type']}")
                print(f"    参数: {f['param']}")
                print(f"    URL : {f['url'][:110]}")
                print(f"    证据: {f['evidence']}")

        print(f"\n合计 {len(findings)} 条")
    return 0


if __name__ == "__main__":
    try:
        import urllib3
        urllib3.disable_warnings()
    except ImportError:
        pass
    sys.exit(main())