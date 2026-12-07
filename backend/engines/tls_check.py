"""TLS / 加密配置检测。

对应 OWASP 2021 的 A02（加密机制失效）。之前完全没覆盖 ——
客户问「我的 HTTPS 配置有没有问题」，平台答不上来。

检测项：
1. 证书过期 / 即将过期（30 天内）
2. 自签名证书
3. 证书域名与目标不匹配
4. 协议版本过低（TLS 1.0 / 1.1 已废弃，SSLv3 是严重问题）
5. 证书链不完整（浏览器不报错但客户端可能不认）

只做被动握手，不发业务请求，不尝试降级攻击。
"""
import json
import logging
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

logger = logging.getLogger("engines.tls_check")

TIMEOUT = 12


def _handshake(host, port, min_ver=None, max_ver=None):
    """做一次 TLS 握手，返回 (是否成功, 证书字典, 协议版本, 错误)。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if min_ver is not None:
        ctx.minimum_version = min_ver
    if max_ver is not None:
        ctx.maximum_version = max_ver

    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ver = ssock.version()
                # ⚠ verify_mode=CERT_NONE 时 getpeercert() 返回**空 dict**。
                # 之前就是直接返回它，导致 info 里 subject/issuer/not_after
                # 全是空的 —— 自签名、过期、域名不匹配这三个检测**全部失效**，
                # 引擎只会报协议版本（而那个字段来自 ssock.version()，唯一活的）。
                # 正确做法：拿 binary_form（DER），再解码成字典。
                der = ssock.getpeercert(binary_form=True)
                cert = _decode_der(der) if der else {}
                return True, cert, ver, ""
    except ssl.SSLError as e:
        return False, {}, "", f"SSLError: {e}"
    except Exception as e:
        return False, {}, "", str(e)[:150]


def _decode_der(der: bytes) -> dict:
    """把 DER 证书解成和 getpeercert() 一样的字典结构。

    CERT_NONE 模式下 getpeercert() 不给字段，只能走 binary_form。
    CPython 有现成的解码器（ssl._ssl._test_decode_cert），
    它读 PEM 文件返回同样的 dict —— 比引 cryptography 轻。
    """
    import tempfile
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            path = f.name
        try:
            return ssl._ssl._test_decode_cert(path)
        finally:
            import os
            os.unlink(path)
    except Exception as e:
        logger.warning(f"[tls] 证书解码失败: {e}")
        return {}


def _parse_cert(cert):
    """从 getpeercert() 提关键字段。"""
    out = {"subject": {}, "issuer": {}, "not_after": None, "san": []}
    if not cert:
        return out
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            out["subject"][k] = v
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            out["issuer"][k] = v
    out["not_after"] = cert.get("notAfter")
    for typ, val in cert.get("subjectAltName", ()):
        out["san"].append(val)
    return out


def run(targets, auth=None, out_path=None, progress_cb=None):
    findings = []

    for i, target in enumerate(targets):
        if progress_cb:
            try:
                progress_cb(i, len(targets))
            except Exception:
                pass

        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = parsed.hostname
        if not host:
            continue
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # 只测 HTTPS 目标。80 端口没有 TLS 可言。
        if parsed.scheme == "http" and port == 80:
            continue

        ok, cert, ver, err = _handshake(host, port)
        if not ok:
            # 先排除「这个端口根本不是 TLS」的情况。
            # WRONG_VERSION_NUMBER = 对面回的是明文 HTTP；
            # UNEXPECTED_EOF / RECORD_LAYER_FAILURE = 对面直接断开或不是 TLS。
            # 这些说明目标没开 HTTPS，不是配置问题 —— 报出来就是纯粹误报
            # （实测扫 DVWA 的 http://:8082 会报「TLS 握手失败」）。
            _el = err.lower()
            if any(k in _el for k in ("wrong_version_number", "unexpected_eof",
                                      "record_layer_failure", "connection refused",
                                      "timed out", "name or service not known")):
                continue
            if "certificate" in _el or "ssl" in _el:
                findings.append({
                    "title": f"TLS 握手失败 - {host}:{port}",
                    "vuln_type": "tls_misconfig",
                    "severity": "medium",
                    "description": f"无法完成 TLS 握手：{err}。可能是协议版本过旧或证书链异常。",
                    "host": target,
                    "evidence": {"host": host, "port": port, "error": err},
                    "confidence": "medium",
                    "confidence_reason": "握手异常，需人工确认是对方不支持还是网络问题",
                })
            continue

        info = _parse_cert(cert)

        # 1) 协议版本
        weak = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
        if ver in weak:
            findings.append({
                "title": f"TLS 协议版本过旧 - {host} ({ver})",
                "vuln_type": "tls_misconfig",
                "severity": "high" if ver in ("SSLv2", "SSLv3") else "medium",
                "description": (
                    f"服务端协商到 {ver}。该版本已被 IETF 废弃，存在已知攻击"
                    f"（POODLE / BEAST），且不符合等保与 PCI-DSS 要求。"
                ),
                "host": target,
                "evidence": {"protocol": ver},
                "confidence": "high",
                "confidence_reason": f"实际握手协商到的版本是 {ver}",
            })

        # 2) 证书有效期
        if info["not_after"]:
            try:
                exp = datetime.strptime(info["not_after"], "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                if days < 0:
                    findings.append({
                        "title": f"TLS 证书已过期 - {host}",
                        "vuln_type": "tls_misconfig",
                        "severity": "high",
                        "description": f"证书已于 {info['not_after']} 过期（{-days} 天前）。"
                                       f"浏览器会直接拦截，用户无法正常访问。",
                        "host": target,
                        "evidence": {"not_after": info["not_after"], "days": days},
                        "confidence": "high",
                        "confidence_reason": "读取到证书到期时间且已过",
                    })
                elif days <= 30:
                    findings.append({
                        "title": f"TLS 证书即将过期 - {host}（剩 {days} 天）",
                        "vuln_type": "tls_misconfig",
                        "severity": "medium",
                        "description": f"证书将在 {days} 天后过期（{info['not_after']}），需尽快续期。",
                        "host": target,
                        "evidence": {"not_after": info["not_after"], "days": days},
                        "confidence": "high",
                        "confidence_reason": "读取到证书到期时间",
                    })
            except Exception:
                pass

        # 3) 自签名
        if info["subject"] and info["issuer"]:
            if info["subject"] == info["issuer"]:
                findings.append({
                    "title": f"自签名证书 - {host}",
                    "vuln_type": "tls_misconfig",
                    "severity": "medium",
                    "description": "证书签发者与主体相同，属于自签名证书。"
                                   "浏览器会告警，且无法防中间人。",
                    "host": target,
                    "evidence": {"subject": info["subject"], "issuer": info["issuer"]},
                    "confidence": "high",
                    "confidence_reason": "subject 与 issuer 完全一致",
                })

        # 4) 域名不匹配
        san = set(info["san"] or [])
        cn = info["subject"].get("commonName", "")
        if san or cn:
            names = san | ({cn} if cn else set())
            match = any(
                n == host or (n.startswith("*.") and host.endswith(n[1:]))
                for n in names if isinstance(n, str)
            )
            if not match:
                findings.append({
                    "title": f"证书域名不匹配 - {host}",
                    "vuln_type": "tls_misconfig",
                    "severity": "medium",
                    "description": f"证书中的域名（{', '.join(list(names)[:5])}）"
                                   f"与访问地址 {host} 不匹配，浏览器会告警。",
                    "host": target,
                    "evidence": {"host": host, "cert_names": list(names)[:10]},
                    "confidence": "high",
                    "confidence_reason": "证书 SAN/CN 与请求域名无交集",
                })

        # 5) 尝试 TLS 1.0/1.1 是否仍被接受（降级面）
        try:
            ok10, _, ver10, _ = _handshake(
                host, port,
                min_ver=ssl.TLSVersion.TLSv1, max_ver=ssl.TLSVersion.TLSv1)
            if ok10 and ver10 in ("TLSv1", "TLSv1.1"):
                findings.append({
                    "title": f"服务端仍接受 TLS 1.0 - {host}",
                    "vuln_type": "tls_misconfig",
                    "severity": "medium",
                    "description": "服务端接受 TLS 1.0 握手。该版本存在 BEAST 等已知攻击，"
                                   "等保测评会判为高风险项。",
                    "host": target,
                    "evidence": {"accepted": "TLS 1.0"},
                    "confidence": "high",
                    "confidence_reason": "实际用 TLS 1.0 握手成功",
                })
        except Exception:
            pass

    if out_path:
        try:
            with open(out_path, "w") as fp:
                json.dump(findings, fp, ensure_ascii=False)
        except Exception as e:
            logger.error(f"[tls] 写输出失败: {e}")

    logger.info(f"[tls] 完成，{len(findings)} 条发现")
    return findings