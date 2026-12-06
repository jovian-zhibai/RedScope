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
)

SKIP_LINK = ("logout", "signout", "sign_out", "log_out", "exit", "quit", "delete")


def _tokens(html: str) -> set[str]:
    """把 HTML 压成词集合，用于比对两份响应是不是同一份内容。"""
    text = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    words = re.findall(r"[\w\u4e00-\u9fff]{3,}", text.lower())
    return set(words)


def _login(client: httpx.Client, origin: str, url: str, user: str, pwd: str) -> bool:
    try:
        r = client.get(url, timeout=TIMEOUT)
        m = re.search(r"""user_token['"]\s+value=['"]([^'"]+)""", r.text)
        data = {"username": user, "password": pwd, "Login": "Login"}
        if m:
            data["user_token"] = m.group(1)
        client.post(url, data=data, timeout=TIMEOUT)
        # 登录必须验证：凭据错时服务端返回 200 + 登录页，
        # 不校验会让整轮对比建立在「两个账号都没登进去」的假基础上。
        chk = client.get(origin + "/index.php", timeout=TIMEOUT)
        return "logout" in chk.text.lower()
    except Exception:
        return False


def _crawl(client: httpx.Client, base: str, max_pages: int = 25) -> list[str]:
    """收集高权限账号能访问的站内 URL（含带参数的）。"""
    seen = set()
    urls = []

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
    return urls


def run(targets, auth=None, out_path=None):
    """auth.accounts = [{"user","pass","role":"high"}, {"user","pass","role":"low"}]"""
    auth = auth or {}
    accounts = auth.get("accounts") or []
    if len(accounts) < 2:
        logger.warning("[authz-check] 需要两个账号（高权限 + 低权限），跳过")
        return []

    high = next((a for a in accounts if a.get("role") == "high"), accounts[0])
    low = next((a for a in accounts if a.get("role") == "low"), accounts[-1])
    login_url_tpl = auth.get("login_url", "")

    results = []

    for target in targets:
        base = target.rstrip("/")
        origin = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
        login_url = login_url_tpl or (origin + "/login.php")

        with httpx.Client(headers={"User-Agent": UA}, verify=False,
                          follow_redirects=True) as hi, \
             httpx.Client(headers={"User-Agent": UA}, verify=False,
                          follow_redirects=True) as lo:

            if not _login(hi, origin, login_url, high.get("user", ""), high.get("pass", "")):
                logger.warning(f"[authz-check] 高权限账号登录失败: {high.get('user')}")
                continue
            if not _login(lo, origin, login_url, low.get("user", ""), low.get("pass", "")):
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
                if not hit_mark and not hit_path:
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
                        "sensitive_mark": hit_mark or hit_path,
                    },
                    "confidence": "high",
                    "confidence_reason": (
                        f"低权限访问敏感功能返回 {r_lo.status_code}，"
                        f"内容相似度 {jac:.0%}，命中「{hit_mark or hit_path}」"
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
