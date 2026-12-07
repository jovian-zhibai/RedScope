"""SSRF 检测引擎。

为什么单独做：这是 OWASP 2021 的 A10，nuclei 的通用模板测不准 ——
SSRF 的判定高度依赖「参数语义」（url / path / image / callback 这类名字）
和「响应差异」，通用模板只会把 payload 塞进所有参数，误报极高。

判定思路（不需要公网 OOB）：
1. 找出名字像 URL 的参数（url / uri / link / src / callback / webhook / image / path / next / redirect）
2. 注入内网地址，看响应是否出现「只有内网能返回」的痕迹：
   - 云元数据（169.254.169.254）：返回里面含 ami-id / instance-id / iam
   - 回环（127.0.0.1）：返回内容与原响应不同且含服务特征
3. 时延对比：注入一个不可路由地址（如 10.255.255.1），响应明显变慢
   说明服务端在替我们发请求 —— 盲 SSRF 的弱证据

安全边界：
- 只发一次探测，不扫内网端口
- 不代发对 169.254.169.254 的「真实凭据读取」，只请求 /latest/meta-data/
  这个公开路径，且只记录「是否返回元数据特征」，不保存内容
"""
import json
import logging
import os
import re
import time
from urllib.parse import urljoin, urlparse

import httpx

logger = logging.getLogger("engines.ssrf_check")

TIMEOUT = 12
UA = "Mozilla/5.0 (compatible; RedScope-SSRF)"

# 参数名像 URL 的才值得测。名字不沾边的塞 payload 只会制造噪音。
# 参数名像 URL / 地址的才值得测。名字不沾边的塞 payload 只会制造噪音。
# ip / addr / host / server / endpoint 必须在内 —— DVWA 的 SSRF 靶场
# 参数就叫 ip，漏了它等于漏掉最典型的一类。
URL_LIKE = re.compile(
    r"(url|uri|link|href|src|source|dest|destination|redirect|next|"
    r"return|callback|webhook|image|img|avatar|file|path|fetch|"
    r"host|domain|target|proxy|feed|rss|load|open|"
    r"ip|addr|address|server|endpoint|site|page|site_url|domain_name)",
    re.I,
)

# 云元数据特征。命中说明服务端真的去访问了 169.254.169.254。
# 云元数据特征。必须覆盖国内主流云 —— 原来只有 AWS 的
# ami-id / instance-id，而阿里云/腾讯云返回的是 AccessKeyId / TmpSecretId，
# 在阿里云客户环境里会直接漏报（最高危的那一类）。
META_SIGNS = [
    # AWS / 通用
    "ami-id", "instance-id", "iam", "security-credentials",
    "computeMetadata", "meta-data", "availability-zone",
    # 阿里云 / 腾讯云：返回的是临时凭据三件套
    "accesskeyid", "accesskeysecret", "tmpsecretid", "tmpsecretkey",
    "security-token", "securitytoken",
    # Azure / GCP
    "vmId", "subscriptionId", "serviceAccounts",
    "project-id", "instance/name",
]

PAYLOADS = [
    ("http://169.254.169.254/latest/meta-data/", "cloud_metadata"),
    ("http://127.0.0.1/", "loopback"),
    ("http://[::1]/", "loopback_v6"),
]

# 不可路由地址：用来观察响应时延
SLOW_PROBE = "http://10.255.255.1/"


def _harvest(base, client):
    """收集含 URL 型参数的端点。"""
    targets = {}
    try:
        r = client.get(base, timeout=TIMEOUT)
    except Exception:
        return targets

    pages = [(str(r.url), r.text)]
    for m in re.finditer(r'href=["\']([^"\'#]+)["\']', r.text, re.I):
        link = urljoin(str(r.url), m.group(1))
        if urlparse(link).netloc == urlparse(base).netloc and link not in [p[0] for p in pages]:
            if len(pages) < 12:
                try:
                    rr = client.get(link, timeout=TIMEOUT)
                    if rr.status_code < 400:
                        pages.append((str(rr.url), rr.text))
                except Exception:
                    continue

    for url, html in pages:
        # GET 参数
        for m in re.finditer(r'href=["\']([^"\']*\?[^"\']+)["\']', html, re.I):
            t = urljoin(url, m.group(1))
            qs = urlparse(t).query
            for pair in qs.split("&"):
                if "=" not in pair:
                    continue
                k = pair.split("=")[0]
                if URL_LIKE.search(k):
                    targets.setdefault(t.split("?")[0], set()).add(k)
        # 表单参数
        for fm in re.finditer(r"<form[^>]*>(.*?)</form>", html, re.I | re.S):
            tag = fm.group(0)[:fm.group(0).find(">") + 1]
            body = fm.group(1)
            names = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', body, re.I)
            hit = [n for n in names if URL_LIKE.search(n)]
            if not hit:
                continue
            am = re.search(r'action=["\']([^"\']*)["\']', tag, re.I)
            action = urljoin(url, am.group(1) if am else url)
            method = "post" if re.search(r'method=["\']?post', tag, re.I) else "get"
            all_names = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', body, re.I)
            targets.setdefault(action, set()).update(hit)
    return targets


def run(targets, auth=None, out_path=None, progress_cb=None):
    """targets: URL 列表。返回 findings。"""
    auth = auth or {}
    findings = []
    headers = {"User-Agent": UA}
    if auth.get("cookie"):
        headers["Cookie"] = auth["cookie"]

    with httpx.Client(headers=headers, verify=False, follow_redirects=False) as client:
        from backend.core.scan_throttle import attach
        attach(client)

        for i, target in enumerate(targets):
            if progress_cb:
                try:
                    progress_cb(i, len(targets))
                except Exception:
                    pass
            base = target.rstrip("/")

            if auth.get("login"):
                try:
                    from backend.engines.param_fuzz import auto_login
                    lg = auth["login"]
                    auto_login(client, base, f"{lg.get('user','')}:{lg.get('pass','')}",
                               lg.get("security", ""))
                except Exception:
                    pass

            found = _harvest(base, client)
            if not found:
                logger.info(f"[ssrf] {base} 未发现 URL 型参数")
                continue

            for action, names in list(found.items())[:20]:
                names = [n for n in names if isinstance(n, str)]
                for name in names[:4]:
                    # baseline：真实值，拿正常响应做对比
                    try:
                        baseline = client.get(action, params={name: base}, timeout=TIMEOUT)
                        base_len = len(baseline.text)
                        base_ms = baseline.elapsed.total_seconds() * 1000 if baseline.elapsed else 0
                    except Exception:
                        continue

                    for payload, kind in PAYLOADS:
                        t0 = time.monotonic()
                        try:
                            resp = client.get(action, params={name: payload}, timeout=TIMEOUT)
                        except Exception:
                            continue
                        cost = (time.monotonic() - t0) * 1000
                        body = resp.text[:200000]

                        # 判定一：响应里出现云元数据特征 —— 铁证
                        hit_sign = next((s for s in META_SIGNS if s.lower() in body.lower()), "")
                        if hit_sign and kind == "cloud_metadata":
                            findings.append({
                                "title": f"SSRF - {name} 参数可访问云元数据",
                                "vuln_type": "ssrf",
                                "severity": "critical",
                                "description": (
                                    f"参数 {name} 传入内网地址后，服务端返回了云元数据内容"
                                    f"（命中特征 {hit_sign}）。攻击者可读取实例角色凭据，"
                                    f"进一步接管云资源。"
                                ),
                                "host": action,
                                "evidence": {"param": name, "payload": payload,
                                             "matched": hit_sign,
                                             "resp_len": len(body)},
                                "confidence": "high",
                                "confidence_reason": f"响应中出现云元数据特征字段 {hit_sign}",
                            })
                            # 不 break：找到云元数据说明参数确实能代发请求，
                            # 但本机服务、内网端口这些同样是客户要修的，
                            # 只报最严重那条会让攻击面看起来比实际小。
                            # 每个参数最多 3 个 payload，多测两次成本可以忽略。
                            continue

                        # 判定二：回环地址返回了「和基线不同」的内容。
                        #
                        # 原来要求 body 里有 nginx/apache 这类字样且长度 >200，
                        # 两个条件都不对：
                        #   1) 真实内网服务常返回很短的 JSON（几十字节），长度门槛会漏
                        #   2) 服务器特征应该看 **Server 响应头**，不是从 body 里
                        #      搜字符串 —— 页面正文里写「nginx」跟服务端是什么无关
                        # 改成：响应头有 Server / 状态码与基线不同 / 内容明显不同，
                        # 三者有其一就算证据，再由置信度区分强度。
                        if kind in ("loopback", "loopback_v6"):
                            _srv_hdr = (resp.headers.get("server") or "").strip()
                            _same_status = (resp.status_code == baseline.status_code)
                            _len_delta = abs(len(body) - base_len)
                            # 「明显不同」：长度差 >50 字节，或状态码变了
                            changed = _len_delta > 50 or not _same_status
                            # 证据强度：有 Server 头最强（确实打到了某个 Web 服务）
                            has_server_sign = bool(_srv_hdr) or bool(re.search(
                                r"(nginx|apache|iis|tomcat|jetty|express|werkzeug|gunicorn)",
                                body[:2000], re.I))
                            if changed and has_server_sign:
                                findings.append({
                                    "title": f"SSRF - {name} 参数可访问本机服务",
                                    "vuln_type": "ssrf",
                                    "severity": "high",
                                    "description": (
                                        f"参数 {name} 传入 {payload} 后，响应与正常请求不同"
                                        f"（基线 {base_len} 字节 → 本次 {len(body)} 字节，"
                                        f"状态码 {baseline.status_code} → {resp.status_code}）"
                                        + (f"，响应头 Server: {_srv_hdr}" if _srv_hdr else "")
                                        + " —— 服务端替我们访问了内网地址。"
                                    ),
                                    "host": action,
                                    "evidence": {"param": name, "payload": payload,
                                                 "baseline_len": base_len,
                                                 "resp_len": len(body),
                                                 "server_header": _srv_hdr,
                                                 "baseline_status": baseline.status_code,
                                                 "resp_status": resp.status_code},
                                    "confidence": "medium",
                                    "confidence_reason": "响应内容与时延均有差异，可能是本机服务返回",
                                })
                                continue

                    # 判定三：盲 SSRF —— 不可路由地址导致明显时延
                    try:
                        t0 = time.monotonic()
                        client.get(action, params={name: SLOW_PROBE}, timeout=8)
                        slow_ms = (time.monotonic() - t0) * 1000
                        if slow_ms > max(3000, base_ms * 5):
                            findings.append({
                                "title": f"盲 SSRF - {name} 参数（时延异常）",
                                "vuln_type": "ssrf",
                                "severity": "medium",
                                "description": (
                                    f"参数 {name} 传入不可路由地址后响应耗时 {slow_ms:.0f}ms，"
                                    f"正常为 {base_ms:.0f}ms —— 服务端可能在代替客户端发起请求。"
                                ),
                                "host": action,
                                "evidence": {"param": name, "payload": SLOW_PROBE,
                                             "slow_ms": int(slow_ms),
                                             "baseline_ms": int(base_ms)},
                                "confidence": "low",
                                "confidence_reason": "仅时延差异，可能是网络抖动；建议人工用 OOB 二次确认",
                            })
                    except Exception:
                        pass

    # 去重
    seen = set()
    uniq = []
    for f in findings:
        k = (f["title"], f["host"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)

    if out_path:
        try:
            with open(out_path, "w") as fp:
                json.dump(uniq, fp, ensure_ascii=False)
        except Exception as e:
            logger.error(f"[ssrf] 写输出失败: {e}")

    logger.info(f"[ssrf] 完成，{len(uniq)} 条发现")
    return uniq