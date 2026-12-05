"""TLS / 国密识别。

为什么需要它：政务、金融、国企按合规要求上国密（SM2/SM3/SM4），
现场用 Burp 这类工具抓不到包——不是配置错，是底层密码算法就不一样。
提前识别出来，能省掉现场半小时的排查。

本模块的边界要说清：
- 标准 OpenSSL 不实现 GMTLS 协议。如果目标只支持国密套件，握手会直接失败。
  失败**不等于**一定是国密（也可能是不支持老协议、IP 封禁、双向认证），
  所以输出里只说"疑似"，并给出人工验证的命令。
- 能握手成功时，证书里的算法 OID 是硬证据：SM2 的 OID 是 1.2.156.10197.1.301。
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()

# 国密相关 OID
SM_OIDS = {
    "1.2.156.10197.1.301": "SM2 公钥",
    "1.2.156.10197.1.401": "SM3 摘要",
    "1.2.156.10197.1.501": "SM2-with-SM3 签名",
    "1.2.156.10197.1.104": "SM4 分组密码",
}


class ProbeRequest(BaseModel):
    host: str
    port: int = 443
    timeout: float = 5.0
    server_name: str = Field("", description="SNI，留空则用 host")


def _key_alg(pub) -> str:
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC {pub.curve.name}（不是 SM2）"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA {pub.key_size}"
    return type(pub).__name__


def _build_context() -> ssl.SSLContext:
    # 不校验，只探测：目标是测试对象，证书多半是自签或过期的
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        # 尽量放开老协议与弱套件，才能看清目标支持什么
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except Exception:
        pass
    return ctx


def _retry_alt_family(host: str, port: int, sni: str, timeout: float) -> dict:
    """换地址族 + 放宽套件重试一次。用来区分「国密」和「WAF/网络问题」。"""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except Exception:
        return {"ok": False}
    seen_families = []
    for info in infos:
        family = info[0]
        if family in seen_families:
            continue
        seen_families.append(family)
        if len(seen_families) == 1:
            continue  # 第一轮已经试过默认地址族
        try:
            ctx = _build_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(info[4])
            with ctx.wrap_socket(sock, server_hostname=sni) as ss:
                cipher = ss.cipher() or ("", "", 0)
                der = ss.getpeercert(binary_form=True)
            info_out = {
                "tls_version": ss.version() if hasattr(ss, "version") else "",
                "cipher": cipher[0],
                "via": "IPv6" if family == socket.AF_INET6 else "IPv4",
            }
            if der:
                try:
                    cert = x509.load_der_x509_certificate(der)
                    info_out["cert"] = {
                        "subject": cert.subject.rfc4514_string()[:200],
                        "issuer": cert.issuer.rfc4514_string()[:200],
                        "signature_algorithm": SM_OIDS.get(cert.signature_algorithm_oid.dotted_string)
                        or cert.signature_algorithm_oid._name,
                        "public_key": _key_alg(cert.public_key()),
                    }
                except Exception:
                    pass
            return {"ok": True, "info": info_out}
        except Exception:
            continue
    reason = "目标只解析到一个地址族" if len(seen_families) <= 1 else "其它地址族也握手失败"
    if socket.AF_INET6 in seen_families:
        # 容器常无 IPv6 出口，这会让「换地址族」这条排除法失效
        reason += "（已尝试 IPv6；若容器无 IPv6 出口则此路不通，建议在宿主机或用 Kali 复核）"
    return {"ok": False, "reason": reason}


@router.post("/tls-probe")
def tls_probe(req: ProbeRequest):
    """探测目标的 TLS 配置与证书算法，判断是否走国密。"""
    host = req.host.strip()
    sni = (req.server_name or host).strip()
    out: dict[str, Any] = {
        "host": host, "port": req.port, "server_name": sni,
        "tcp_reachable": False, "tls_ok": False,
    }

    # 1) TCP 是否通
    try:
        sock = socket.create_connection((host, req.port), timeout=req.timeout)
        out["tcp_reachable"] = True
    except Exception as e:
        out["verdict"] = "TCP 不可达"
        out["detail"] = str(e)
        return out

    # 2) TLS 握手
    try:
        ctx = _build_context()
        with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
            cipher = ssock.cipher() or ("", "", 0)
            out["tls_ok"] = True
            out["tls_version"] = ssock.version()
            out["cipher"] = cipher[0]
            out["cipher_bits"] = cipher[2]
            try:
                out["negotiated_protocol"] = ssock.selected_alpn_protocol()
            except Exception:
                pass

            der = ssock.getpeercert(binary_form=True)
    except ssl.SSLError as e:
        out["detail"] = str(e)
        # 握手失败有三种常见原因，不能直接归到国密：
        #   ① 目标只支持 GMTLS（国密）
        #   ② WAF / 反爬按 IP、SNI 或 TLS 指纹拒连（国内站点很常见）
        #   ③ 只支持老协议或特殊套件
        # 先换个地址族重试一次：能通就说明不是国密。
        retry = _retry_alt_family(host, req.port, sni, req.timeout)
        if retry.get("ok"):
            out.update(retry["info"])
            out["tls_ok"] = True
            out["verdict"] = (
                f"标准 TLS（{retry['info'].get('tls_version')} / {retry['info'].get('cipher')}，"
                f"换 {retry['info'].get('via')} 后握手成功）"
            )
            out["detail"] = (
                f"默认地址族握手失败但 {retry['info'].get('via')} 成功，"
                f"说明失败原因是网络/WAF 侧，不是国密。"
            )
            out["gm_suspected"] = False
            out["first_attempt_error"] = str(e)
            return out

        out["verdict"] = "握手失败：可能是国密 TLS、WAF 拦截或协议不匹配（无法自动区分）"
        out["gm_suspected"] = None  # 未知，不给假结论
        out["retry_reason"] = retry.get("reason", "")
        out["manual_check"] = (
            "三种可能，按顺序排除：\n"
            f"  1) 换地址族/协议再试：openssl s_client -connect {host}:{req.port} -servername {sni} -4 / -6\n"
            "  2) 换个网络环境试（WAF 常按来源 IP 拦截）\n"
            f"  3) 国密工具复核：gmssl s_client -connect {host}:{req.port} -gm -quiet\n"
            "国密工具能通、标准工具不通，才算国密。"
        )
        return out
    except Exception as e:
        out["verdict"] = "TLS 握手异常"
        out["detail"] = str(e)
        return out
    finally:
        try:
            sock.close()
        except Exception:
            pass

    if not der:
        out["verdict"] = "握手成功但没有拿到证书"
        return out

    # 3) 解析证书算法
    try:
        cert = x509.load_der_x509_certificate(der)
        sig_oid = cert.signature_algorithm_oid.dotted_string
        sig_name = SM_OIDS.get(sig_oid) or cert.signature_algorithm_oid._name
        pub = cert.public_key()

        cert_info: dict[str, Any] = {
            "subject": cert.subject.rfc4514_string()[:200],
            "issuer": cert.issuer.rfc4514_string()[:200],
            "signature_algorithm": sig_name,
            "signature_oid": sig_oid,
            "public_key": _key_alg(pub),
            "serial": format(cert.serial_number, "x")[:40],
            "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        }
        out["cert"] = cert_info
        try:
            na = cert.not_valid_after_utc
            cert_info["not_after"] = na.isoformat()
            cert_info["expired"] = na < datetime.now(timezone.utc)
        except Exception:
            pass

        # 公钥算法 OID 也可能直接是 SM2
        sm_hits = [v for k, v in SM_OIDS.items() if k in (sig_oid,)]
        out["gm_suspected"] = bool(sm_hits)
        if sm_hits:
            out["verdict"] = f"国密证书：{sig_name}"
            out["detail"] = "证书签名算法是国密算法。注意：能握上手说明 TLS 层仍走标准协议，但业务数据可能另有国密封装。"
        else:
            out["verdict"] = f"标准 TLS（{out.get('tls_version')} / {out.get('cipher')}）"
    except Exception as e:
        out["verdict"] = "证书解析失败"
        out["detail"] = str(e)

    return out


@router.get("/tls-probe/oids")
def tls_oids():
    """国密相关 OID 对照表，便于人工核对证书。"""
    return {
        "oids": SM_OIDS,
        "note": "标准 OpenSSL 不支持 GMTLS 协议本身；只能通过握手失败 + 国密工具复核来判断。",
        "manual_commands": [
            "gmssl s_client -connect <host>:443 -gm -quiet",
            "gmssl x509 -in cert.pem -noout -text   # 看 Signature Algorithm",
            "openssl s_client -connect <host>:443 -showcerts </dev/null 2>/dev/null | openssl x509 -noout -text",
        ],
    }