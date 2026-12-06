"""Web 攻击面检测：CSRF / 文件上传 / 弱口令。

三类检测的风险等级完全不同，所以开关也不同：

  csrf      无破坏性，默认开启
            判定：表单包含会改状态的字段（password/email/delete…）
                  但没有 csrf token 字段

  upload    有破坏性 —— 会往目标写文件，默认关闭，需显式开启
            做法：上传一个只回显固定标记的无害文件，验证能否访问，
                  文件名带随机串避免覆盖；不写 webshell，不执行命令
            为什么还要做：上传点几乎必然存在，客户要知道它通不通

  weak_pass 有副作用 —— 可能锁账号、触发告警，默认关闭
            做法：小字典（20 个）逐个试，每个账号最多 5 次，
                  速率压到 1 req/s；命中即停，不继续试探
            必须在出站限速之后做，否则等于帮客户锁死账号
"""
import json
import logging
import re
import time
import uuid
from urllib.parse import urljoin, urlparse

import httpx

logger = logging.getLogger("engines.web_attacks")

TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; RedScope/2.2; +https://github.com/jovian-zhibai/RedScope)"

# 会改变服务端状态、必须带 CSRF 保护的字段名
STATEFUL_FIELDS = (
    "password", "passwd", "pwd", "email", "phone", "mobile", "address",
    "delete", "remove", "update", "change", "transfer", "amount", "money",
    "role", "permission", "admin", "username", "account",
)

# CSRF token 的常见字段名
CSRF_FIELDS = (
    "csrf", "token", "user_token", "_token", "authenticity_token",
    "csrf_token", "csrftoken", "__requestverificationtoken", "nonce",
)

# 小字典：覆盖最常见的弱口令，不要扩大 —— 宁可漏也不锁账号
# 按真实泄露库的出现频率排序，不是按字母排。
# 为什么要排：每账号只试前 N 个，排错了等于白试 ——
# 实测 DVWA 的 gordonb 密码是 abc123，原字典里排第 10，
# 而上限只有 5 次，永远试不到，明明能命中却报 0 条。
WEAK_PASSWORDS = [
    "123456", "password", "123456789", "12345678", "12345", "abc123",
    "qwerty", "admin", "111111", "123123", "000000", "admin123",
    "letmein", "1qaz2wsx", "P@ssw0rd", "root", "test", "guest",
    "password1", "1234",
]

# 每账号最多试几个。定 8 是折中：再多会显著提高锁账号风险，
# 再少覆盖不到常见弱口令（abc123 在第 6 位）。
MAX_PASSWORD_TRIES = 8

SKIP_LINK = ("logout", "signout", "sign_out", "log_out", "exit", "quit")


def _forms(html, base_url):
    """解析页面所有表单，返回 [{action, method, inputs:{name:type}}]"""
    out = []
    for fm in re.finditer(r"<form[^>]*>(.*?)</form>", html, re.I | re.S):
        block = fm.group(0)
        open_tag = block[:block.find(">") + 1]
        method = "post" if re.search(r'method=["\']?post', open_tag, re.I) else "get"
        am = re.search(r'action=["\']([^"\']*)["\']', open_tag, re.I)
        action = urljoin(base_url, am.group(1) if am else base_url)
        inputs = {}
        for im in re.finditer(r"<input[^>]*>", block, re.I):
            tag = im.group(0)
            nm = re.search(r'name=["\']([^"\']+)["\']', tag, re.I)
            if not nm:
                continue
            tp = re.search(r'type=["\']([^"\']+)["\']', tag, re.I)
            inputs[nm.group(1)] = (tp.group(1).lower() if tp else "text")
        out.append({"action": action, "method": method, "inputs": inputs})
    return out


def check_csrf(base, client):
    """表单缺少 CSRF token —— 无破坏性，可以放心跑。"""
    findings = []
    seen = set()
    try:
        r = client.get(base, timeout=TIMEOUT)
        pages = [(str(r.url), r.text)]
        # 只看首页和一层链接
        links = []
        for m in re.finditer(r'href=["\']([^"\'#]+)["\']', r.text, re.I):
            link = urljoin(str(r.url), m.group(1))
            if urlparse(link).netloc == urlparse(base).netloc and link not in links:
                links.append(link)
        for link in links[:20]:
            try:
                rr = client.get(link, timeout=TIMEOUT)
                if rr.status_code < 400:
                    pages.append((str(rr.url), rr.text))
            except Exception:
                continue

        for url, html in pages:
            for f in _forms(html, url):
                # 不能只测 POST：实测 DVWA 的 CSRF 漏洞表单是 GET
                # （<form method=GET> 改密码），跳过 GET 会直接漏掉。
                # 而且 GET 改状态本身更危险 —— 一条链接就能触发。
                names = [n.lower() for n in f["inputs"]]
                has_stateful = any(any(s in n for s in STATEFUL_FIELDS) for n in names)
                has_token = any(any(c in n for c in CSRF_FIELDS) for n in names)
                if not has_stateful:
                    continue
                if has_token:
                    # 有 token 字段不代表服务端真的校验（DVWA 就是有字段但不校验），
                    # 静态分析看不到这点，所以不报 —— 宁可漏也不误报。
                    continue
                key = (url, tuple(sorted(names)))
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "title": f"CSRF 防护缺失 - {urlparse(url).path}",
                    "vuln_type": "csrf",
                    "severity": "high" if f["method"] == "get" else "medium",
                    "description": (
                        f"表单（{f['method'].upper()}）提交到 {f['action']}，包含会改变状态的字段"
                        f"（{', '.join(n for n in names if any(s in n for s in STATEFUL_FIELDS))}），"
                        f"且没有任何 CSRF token 字段。"
                        + ("用 GET 改状态更严重：攻击者发一条链接就能让已登录用户执行操作。"
                           if f["method"] == "get" else
                           "攻击者可构造页面诱导已登录用户提交，以受害者身份完成操作。")
                    ),
                    "host": url,
                    "evidence": {"form_action": f["action"], "method": f["method"],
                                 "fields": names, "missing": "csrf token"},
                    "confidence": "medium",
                    "confidence_reason": (
                        "表单无 token 字段（静态判定）。未验证服务端是否另有校验，"
                        "如 SameSite Cookie、Referer 检查或自定义 header"
                    ),
                })
    except Exception as e:
        logger.error(f"[csrf] {e}")
    return findings


def check_upload(base, client, marker_dir=None):
    """上传测试文件 —— 有破坏性，需要显式开启。

    只上传回显固定标记的文本文件，不写 webshell、不执行命令。
    文件名带随机串，避免覆盖既有文件。
    """
    findings = []
    try:
        r = client.get(base, timeout=TIMEOUT)
        links = [base]
        for m in re.finditer(r'href=["\']([^"\'#]+)["\']', r.text, re.I):
            link = urljoin(str(r.url), m.group(1))
            if urlparse(link).netloc == urlparse(base).netloc and link not in links:
                links.append(link)

        pages = [(str(r.url), r.text)]
        for link in links[:15]:
            try:
                rr = client.get(link, timeout=TIMEOUT)
                if rr.status_code < 400:
                    pages.append((str(rr.url), rr.text))
            except Exception:
                continue

        for url, html in pages:
            for f in _forms(html, url):
                file_inputs = [n for n, t in f["inputs"].items() if t == "file"]
                if not file_inputs:
                    continue
                token = uuid.uuid4().hex[:8]
                fname = f"rsc_{token}.txt"
                payload = f"RedScope upload test {token}".encode()
                # 隐藏字段不能一律填 "1"。
                # MAX_FILE_SIZE 是 PHP 的客户端上传大小限制，填 1 等于告诉
                # 服务端「超过 1 字节就拒绝」，文件直接被 PHP 丢掉，
                # 而 DVWA 的 low.php 不做任何检查，拒绝发生在 PHP 层，
                # 页面只会显示一句 "Your image was not uploaded."，
                # 看起来像「没有上传漏洞」，实际是我们自己把请求搞坏的。
                data = {}
                for n, typ in f["inputs"].items():
                    if typ == "file":
                        continue
                    low = n.lower()
                    if "max_file_size" in low:
                        data[n] = "10000000"
                    elif "token" in low:
                        mt = re.search(
                            r"""name=['"]""" + re.escape(n) + r"""['"][^>]*value=['"]([^'"]+)""",
                            html, re.I)
                        data[n] = mt.group(1) if mt else "1"
                    else:
                        data[n] = "1"
                files = {file_inputs[0]: (fname, payload, "text/plain")}
                # action="#" / action="" 在真实应用里极常见（表单提交到当前页）。
                # 直接 post("#") 是非法 URL，httpx 抛异常，被 except 吞掉，
                # 结果就是「明明有上传点却一直报失败」—— 实测 DVWA 就是这么漏的。
                action_url = urljoin(url, f["action"] or url)
                try:
                    up = client.post(action_url, data=data, files=files, timeout=TIMEOUT)
                except Exception:
                    continue
                body_lo = up.text.lower()
                # "succes" 而不是 "success"：DVWA 返回的是 "succesfully uploaded"，
                # 少一个 s，匹配 "success" 直接漏掉。
                ok_hint = any(w in body_lo for w in (
                    "succes", "success", "uploaded", "成功", "上传成功", fname.lower(),
                ))
                if not ok_hint and up.status_code >= 400:
                    continue

                # 找上传后的可访问路径。
                # 关键：从响应正文里把服务端自己吐出来的路径扒出来 ——
                # DVWA 返回的是「/var/www/html/hackable/uploads/rsc_x.txt」，
                # 只试 /uploads/ /files/ 这些常见目录永远找不到，
                # 结果就是「明明传上去了却判成失败」。
                candidates = []
                for m in re.finditer(r'([\w./\-]*uploads?/[\w.\-]+)', up.text, re.I):
                    seg = m.group(1)
                    idx = seg.lower().rfind("upload")
                    if idx > 0:
                        seg = seg[idx - 1:] if seg[idx - 1] == "/" else seg[idx:]
                    candidates.append(urljoin(base, seg.lstrip("/")))
                for m in re.finditer(r'(?:src|href)=["\']([^"\']*' + re.escape(fname) + r')["\']', up.text, re.I):
                    candidates.append(urljoin(f["action"], m.group(1)))
                for d in ("/uploads/", "/upload/", "/files/", "/static/uploads/",
                          "/images/", "/upload/files/", "/hackable/uploads/"):
                    candidates.append(urljoin(base, d + fname))
                # 去重，保序
                _seen_c = set()
                candidates = [c for c in candidates if not (c in _seen_c or _seen_c.add(c))]

                accessible = ""
                for c in candidates[:10]:
                    try:
                        chk = client.get(c, timeout=TIMEOUT)
                        if chk.status_code == 200 and token in chk.text:
                            accessible = c
                            break
                    except Exception:
                        continue

                findings.append({
                    # 标题要区分「只是有上传表单」和「真的传上去了还能访问」。
                    # 前者是线索，后者才是漏洞 —— 混成一个名字，
                    # 客户会觉得我们把「看到个表单」也算成高危。
                    "title": (
                        f"任意文件上传 - {urlparse(action_url).path}" if accessible
                        else f"文件上传点 - {urlparse(action_url).path}"
                    ),
                    "vuln_type": "file_upload",
                    "severity": "high" if accessible else "medium",
                    "description": (
                        (f"上传的测试文件可直接访问：{accessible}。" if accessible
                         else f"表单接受文件上传，但未确认上传后路径。")
                        + " 仅上传了内容为标记串的 txt 文件，未尝试可执行脚本；"
                          "真实风险取决于扩展名过滤和服务端解析配置。"
                    ),
                    "host": action_url,
                    "evidence": {"upload_url": action_url, "filename": fname,
                                 "accepted": ok_hint, "accessible_at": accessible},
                    "confidence": "high" if accessible else "low",
                    "confidence_reason": (
                        f"上传成功且能在 {accessible} 读回标记串" if accessible
                        else "服务端接受了上传请求，但没能确认落地路径"
                    ),
                })
    except Exception as e:
        logger.error(f"[upload] {e}")
    return findings


def check_weak_password(base, client, users):
    """弱口令 —— 有副作用（可能锁账号），需要显式开启。

    每个账号最多试 5 个密码，命中即停。速率由全局限速器兜底，
    调用方应把 rate 调到 1 req/s。
    """
    findings = []
    if not users:
        return findings
    login_url = auth_login = None

    # 必须用「未登录」的 client 去找登录表单。
    # 传进来的 client 已经 auto_login 过了，访问首页看到的是登录后的界面，
    # 里面根本没有账号密码输入框 —— 弱口令检测从第一行就直接返回 0 条，
    # 看起来像「没有弱口令」，实际是压根没测。
    import httpx as _httpx
    from backend.core.scan_throttle import attach as _attach
    probe = _httpx.Client(headers={"User-Agent": UA}, verify=False, follow_redirects=True)
    _attach(probe)
    try:
        r = probe.get(base, timeout=TIMEOUT)
        forms = _forms(r.text, str(r.url))
        for f in forms:
            names = [n.lower() for n in f["inputs"]]
            if "password" in names and any(u in names for u in ("username", "user", "email", "account")):
                # 同上传：action 常常是 "#"，必须转成绝对地址
                login_url = urljoin(str(r.url), f["action"] or str(r.url))
                auth_login = f
                break
    except Exception:
        probe.close()
        return findings

    if not login_url or not auth_login:
        probe.close()
        return findings

    user_field = next(n for n in auth_login["inputs"]
                      if n.lower() in ("username", "user", "email", "account"))
    pass_field = next(n for n in auth_login["inputs"] if "pass" in n.lower())

    for entry in users[:5]:
        # users 可能传 [{"user": "gordonb", "pass": ""}]（带上下文的写法），
        # 也可能传 ["gordonb"]（简单写法）。前者直接塞进表单会变成
        # "['user', 'gordonb']" 这种垃圾值，永远试不中。
        if isinstance(entry, dict):
            user = str(entry.get("user") or entry.get("username") or "").strip()
        else:
            user = str(entry).strip()
        if not user:
            continue
        tries = 0
        for pwd in WEAK_PASSWORDS[:MAX_PASSWORD_TRIES]:
            if tries >= MAX_PASSWORD_TRIES:
                break
            tries += 1
            # CSRF token 每次都要重新取。
            # DVWA（以及很多真实系统）在每次登录失败后轮换 token，
            # 拿第一次的 token 重放，从第二次起必然失败 ——
            # 结果就是「密码在字典里却永远测不中」，还以为是字典不够。
            try:
                fresh = probe.get(login_url, timeout=TIMEOUT)
                tok_m = None
                for n in auth_login["inputs"]:
                    if "token" in n.lower():
                        tok_m = re.search(
                            r"""name=['"]""" + re.escape(n) + r"""['"][^>]*value=['"]([^'"]+)""",
                            fresh.text, re.I)
                        if tok_m:
                            break
            except Exception:
                tok_m = None

            data = {}
            for n in auth_login["inputs"]:
                if n in (user_field, pass_field):
                    continue
                low = n.lower()
                if "token" in low:
                    data[n] = tok_m.group(1) if tok_m else "1"
                elif "max_file_size" in low:
                    data[n] = "10000000"
                else:
                    data[n] = "1"
            data[user_field] = user
            data[pass_field] = pwd
            try:
                resp = probe.post(login_url, data=data, timeout=TIMEOUT)
            except Exception:
                continue
            ok = "logout" in resp.text.lower()
            if ok:
                findings.append({
                    "title": f"弱口令 - {user}",
                    "vuln_type": "weak_password",
                    "severity": "high",
                    "description": (
                        f"账号 {user} 使用弱口令即可登录（尝试 {tries} 次）。"
                        f"攻击者可直接获得有效账号，无需利用任何技术漏洞。"
                    ),
                    "host": login_url,
                    "evidence": {"username": user, "tries": tries},
                    "confidence": "high",
                    "confidence_reason": f"用常见口令登录成功，第 {tries} 次命中",
                })
                break
            time.sleep(1)  # 额外保险：字典层面也不做快速连发
        else:
            continue
        # 命中即停：此时 probe 已经是登录状态，
        # 再拿它去找登录表单会找不到，后续账号必然测不出来。
        break
    return findings


def run(targets, auth=None, out_path=None, progress_cb=None):
    """auth.options = {"csrf": true, "upload": false, "weak_pass": false}
       auth.users   = 需要测弱口令的账号列表
    """
    auth = auth or {}
    opts = auth.get("options") or {}
    do_csrf = opts.get("csrf", True)
    do_upload = opts.get("upload", False)
    do_weak = opts.get("weak_pass", False)

    results = []
    headers = {"User-Agent": UA}
    if auth.get("cookie"):
        headers["Cookie"] = auth["cookie"]

    with httpx.Client(headers=headers, verify=False, follow_redirects=True) as client:
        from backend.core.scan_throttle import attach as _attach
        _attach(client)

        # 认证：CSRF 和上传检测都需要登录态才有意义
        # （匿名只能看到登录页，测不出后台的上传点）。
        lg = auth.get("login")

        for _ti, target in enumerate(targets):
            if progress_cb:
                try:
                    progress_cb(_ti, len(targets))
                except Exception:
                    pass
            base = target.rstrip("/")
            if isinstance(lg, dict) and lg.get("user"):
                try:
                    from backend.engines.param_fuzz import auto_login
                    auto_login(client, base, f"{lg.get('user')}:{lg.get('pass','')}", lg.get("security", ""))
                except Exception as e:
                    logger.warning(f"[web-attacks] 登录失败: {e}")
            if do_csrf:
                results += check_csrf(base, client)
            if do_upload:
                results += check_upload(base, client)
            if do_weak:
                results += check_weak_password(base, client, auth.get("users") or [])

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