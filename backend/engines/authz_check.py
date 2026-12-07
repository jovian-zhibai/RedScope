"""越权检测引擎（垂直 + 水平）。

为什么必须两个账号：
  单账号只能猜「这个接口看起来像管理员接口」，猜不准。
  两个账号可以对比 —— 同样一个 URL，高权限能看到数据、
  低权限也能看到，那就是越权，这是事实不是猜测。

判定为什么要比对内容而不是只看状态码：
  大量应用对无权限请求返回 200 + 「您没有权限」的提示页，
  或者 200 + 重新渲染的首页。只看状态码会把这些全报成越权，
  误报率高到报告没法看。

  所以要求同时满足：
    1. 低权限状态码 200（或 2xx）
    2. 响应体不含「无权限 / 请登录 / forbidden」这类字样
    3. 响应长度不低于高权限的 55%
    4. 去标签后的文本 token 与高权限版本的 Jaccard 相似度 >= 0.45

  四条全过才报，宁可漏也不编。
"""
import json
import logging
import re
from urllib.parse import urljoin, urlparse

import httpx

logger = logging.getLogger("engines.authz_check")

TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; RedScope/2.2; +https://github.com/jovian-zhibai/RedScope)"

DENY_WORDS = (
    "无权限", "没有权限", "权限不足", "拒绝访问", "请先登录", "请登录",
    "access denied", "permission denied", "not authorized", "unauthorized",
    "forbidden", "insufficient privilege", "login required", "please log in",
)

# 敏感功能标志：低权限能访问这些内容才算越权。
#
# 为什么必须有这一层：
# 大部分系统对所有登录用户开放大量普通页面（仪表盘、帮助、设置）。
# 只比对「低权限也能 200 且内容相似」会把它们全报成越权 ——
# 实测 DVWA 一次就误报 10 条（xss_r / csp / security.php 这些
# 本来就该人人可见）。判断越权要看「访问到的是什么」，
# 不是「能不能访问」。
SENSITIVE_MARKS = (
    "用户管理", "用户列表", "全部用户", "删除用户", "添加用户", "新增用户",
    "角色管理", "权限管理", "账号管理", "系统设置", "系统配置",
    "user management", "all users", "user list", "delete user", "add user",
    "manage users", "role management", "permission management",
    "admin panel", "administrator", "system settings", "audit log",
)

# URL 层面也看一层：路径里带这些词的通常是管理接口
SENSITIVE_PATH = (
    "admin", "manage", "management", "authbypass", "user_list", "users.php",
    "settings", "config", "system", "role", "permission", "audit",
    "get_user", "user_data", "list_user", "all_user", "userinfo", "user_info",
)

# 响应体里的用户数据特征：JSON 返回这些字段说明吐出了别人的资料。
# 必须带冒号 —— 只写 "username" 的话，HTML 里的
# <input name="username"> 也会命中，把普通表单页全报成越权
# （实测 DVWA 一次误报 4 条：brute/csrf/captcha/javascript）。
SENSITIVE_FIELDS = (
    '"user_id":', '"userid":', '"username":', '"email":', '"phone":',
    '"mobile":', '"first_name":', '"last_name":', '"real_name":',
    '"id_card":', '"address":', '"password_hash":', '"is_admin":',
)

SKIP_LINK = ("logout", "signout", "sign_out", "log_out", "exit", "quit", "delete")


def _tokens(html: str) -> set[str]:
    """把 HTML 压成词集合，用于比对两份响应是不是同一份内容。"""
    text = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    words = re.findall(r"[\w\u4e00-\u9fff]{3,}", text.lower())
    return set(words)


def _login(client: httpx.Client, origin: str, url: str, user: str, pwd: str,
           security: str = "") -> bool:
    try:
        r = client.get(url, timeout=TIMEOUT)
        m = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", r.text)
        data = {"username": user, "password": pwd, "Login": "Login"}
        if m:
            data["user_token"] = m.group(1)
        client.post(url, data=data, timeout=TIMEOUT)

        # 靶场（DVWA 等）的难度存在 session 里，登录后是默认档。
        # 不设的话测的是「已修补」状态，越权当然测不出来 ——
        # 实测 DVWA impossible 档拒绝、low 档返回完整用户列表，
        # 同一份代码两种结论。
        if security:
            sr = client.get(origin + "/security.php", timeout=TIMEOUT)
            sm = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", sr.text)
            sdata = {"security": security, "seclev_submit": "Submit"}
            if sm:
                sdata["user_token"] = sm.group(1)
            client.post(origin + "/security.php", data=sdata, timeout=TIMEOUT)

        # 登录必须验证：凭据错时服务端返回 200 + 登录页，
        # 不校验会让整轮对比建立在「两个账号都没登进去」的假基础上。
        chk = client.get(origin + "/index.php", timeout=TIMEOUT)
        return "logout" in chk.text.lower()
    except Exception:
        return False


def _crawl(client: httpx.Client, base: str, max_pages: int = 25) -> list[str]:
    """收集高权限账号能访问的站内 URL。

    三类来源：
      1. <a href> —— 普通链接
      2. 表单 action
      3. JS 里的路径字符串 —— 关键补充。
         大量越权漏洞出在 AJAX 接口上（fetch('/api/users')），
         这些地址不在任何 href 里。只爬链接会漏掉最该测的地方：
         实测 DVWA 的 authbypass 低权限能拿到完整用户列表，
         但接口是 JS 调用的，第一版引擎一条都没测到。
    """
    origin = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
    seen = set()
    urls = []

    # 从 JS / 文本里抽形似接口的路径
    API_RE = re.compile(
        r"""['"](/(?:[\w.\-]+/)*(?:[\w.\-]+\.(?:php|asp|aspx|jsp|json|do|action)|api/[\w./\-]+))['"]""",
        re.I,
    )

    def add_candidates(html: str, current: str):
        found = set()
        for m in API_RE.finditer(html):
            p = m.group(1)
            if p.startswith("/"):
                found.add(origin + p)
        for m in re.finditer(r"""<form[^>]*action=["']([^"']+)["']""", html, re.I):
            found.add(urljoin(current, m.group(1)))
        for u in found:
            if urlparse(u).netloc == urlparse(base).netloc:
                urls.append(u)

    def visit(u: str):
        if u in seen or len(seen) >= max_pages:
            return
        seen.add(u)
        try:
            r = client.get(u, timeout=TIMEOUT)
            if r.status_code >= 400:
                return
            if any(w in r.text.lower() for w in DENY_WORDS):
                return
            urls.append(str(r.url))
            add_candidates(r.text, str(r.url))
            for m in re.finditer(r'href=["\']([^"\'#]+)["\']', r.text, re.I):
                link = urljoin(str(r.url), m.group(1))
                if urlparse(link).netloc != urlparse(base).netloc:
                    continue
                if any(s in link.lower() for s in SKIP_LINK):
                    continue
                visit(link)
        except Exception:
            pass

    visit(base)

    # 去重保序
    out = []
    for u in urls:
        if u not in out:
            out.append(u)
    return out[:max_pages * 3]


def run(targets, auth=None, out_path=None, progress_cb=None):
    """auth.accounts = [{"user","pass","role":"high"}, {"user","pass","role":"low"}]"""
    auth = auth or {}
    accounts = auth.get("accounts") or []
    if len(accounts) < 2:
        # 这个跳过原因必须足够醒目：用户看到「越权 0 条」时，
        # 大概率不是目标没有越权，而是压根没配两个账号。
        logger.warning(
            "[authz-check] 跳过：需要至少 2 个账号（一个高权限、一个低权限）才能测越权。"
            f"当前只收到 {len(accounts)} 个。请在扫描的认证配置里填 accounts。"
        )
        return []

    high = next((a for a in accounts if a.get("role") == "high"), accounts[0])
    low = next((a for a in accounts if a.get("role") == "low"), accounts[-1])
    login_url_tpl = auth.get("login_url", "")

    results = []

    for _ti, target in enumerate(targets):
        if progress_cb:
            try:
                progress_cb(_ti, len(targets))
            except Exception:
                pass
        base = target.rstrip("/")
        origin = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
        login_url = login_url_tpl or (origin + "/login.php")

        with httpx.Client(headers={"User-Agent": UA}, verify=False,
                          follow_redirects=True) as hi, \
             httpx.Client(headers={"User-Agent": UA}, verify=False,
                          follow_redirects=True) as lo:

            from backend.core.scan_throttle import attach as _attach
            _attach(hi)
            _attach(lo)

            sec = auth.get("security", "")
            if not sec:
                # DVWA 这类靶场默认是 impossible（全部修补），
                # 不把安全档位降下来，越权一定测不出 —— 而界面上只会看到
                # 「越权 0 条」，看起来像目标没问题。这个提示不能省。
                logger.warning(
                    "[authz-check] 未指定 security 档位。如果目标有难度/等级开关"
                    "（如 DVWA），请在 auth.login.security 里指定 low。"
                )
            if not _login(hi, origin, login_url, high.get("user", ""), high.get("pass", ""), sec):
                logger.warning(f"[authz-check] 高权限账号登录失败: {high.get('user')}")
                continue
            if not _login(lo, origin, login_url, low.get("user", ""), low.get("pass", ""), sec):
                logger.warning(f"[authz-check] 低权限账号登录失败: {low.get('user')}")
                continue

            # 高权限能看到的页面
            pages = _crawl(hi, base)
            logger.info(f"[authz-check] 高权限可达 {len(pages)} 个页面，开始对比")

            for url in pages:
                try:
                    r_hi = hi.get(url, timeout=TIMEOUT)
                    r_lo = lo.get(url, timeout=TIMEOUT)
                except Exception:
                    continue

                if r_hi.status_code >= 400 or r_lo.status_code >= 400:
                    continue

                lo_text = r_lo.text.lower()
                if any(w in lo_text for w in DENY_WORDS):
                    continue
                if len(r_lo.text) < len(r_hi.text) * 0.55:
                    continue

                t_hi, t_lo = _tokens(r_hi.text), _tokens(r_lo.text)
                if not t_hi or not t_lo:
                    continue
                jac = len(t_hi & t_lo) / len(t_hi | t_lo)
                if jac < 0.45:
                    continue

                # 登录页/首页这类"本来就该所有人可见"的跳过
                path = urlparse(url).path.rstrip("/") or "/"
                if path in ("/", "/index.php", "/about.php", "/instructions.php",
                            "/login.php", "/setup.php"):
                    continue

                # 关键过滤：必须是敏感功能。
                # 低权限访问到「所有人都能看的普通页面」不算越权，
                # 访问到「用户列表、系统配置、管理接口」才躁。
                lo_low = r_lo.text.lower()
                hit_mark = next((m for m in SENSITIVE_MARKS if m.lower() in lo_low), "")
                hit_path = next((p for p in SENSITIVE_PATH if p in path.lower()), "")
                # 数据字段只在响应确实是 JSON 时才看，
                # 否则 HTML 表格/表单里的同名词会被误判。
                looks_json = r_lo.text.lstrip()[:1] in ("{", "[")
                hit_field = ""
                if looks_json:
                    hit_field = next((f for f in SENSITIVE_FIELDS if f in lo_low), "")
                if not hit_mark and not hit_path and not hit_field:
                    continue

                results.append({
                    "title": f"越权访问 - {path}",
                    "vuln_type": "auth_bypass",
                    "severity": "high",
                    "description": (
                        f"低权限账号（{low.get('user')}）可以直接访问"
                        f"高权限账号（{high.get('user')}）的敏感功能 {path}"
                        f"（命中「{hit_mark or hit_path}」），响应内容与高权限版本"
                        f"相似度 {jac:.0%}。说明该功能只在前端隐藏了入口，"
                        f"后端没有做权限校验。"
                    ),
                    "host": url,
                    "evidence": {
                        "url": url,
                        "high_user": high.get("user"),
                        "low_user": low.get("user"),
                        "high_status": r_hi.status_code,
                        "low_status": r_lo.status_code,
                        "high_len": len(r_hi.text),
                        "low_len": len(r_lo.text),
                        "similarity": round(jac, 3),
                        "sensitive_mark": hit_mark or hit_path or hit_field,
                    },
                    "confidence": "high",
                    "confidence_reason": (
                        f"低权限访问敏感功能返回 {r_lo.status_code}，"
                        f"内容相似度 {jac:.0%}，命中「{hit_mark or hit_path or hit_field}」"
                    ),
                })

    if out_path:
        from pathlib import Path as _P
        _P(out_path).parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)

    return results


def parse(file_path, output_dir):
    try:
        with open(file_path) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []