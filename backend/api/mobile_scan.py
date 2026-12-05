"""小程序 / APP 静态扫描。

不调用 jadx：APK 本身就是 zip，DEX 与 AXML 里都有可读字符串池，
把字符串抽出来做特征匹配，能拿到 80% 的现场需要的东西（域名、密钥、权限、SDK），
还不用在 backend 镜像里塞一个 200MB 的 JRE。

能做的：包信息、API 域名、硬编码密钥、权限、第三方 SDK、证书 pinning 迹象、加固迹象。
不能做的：真正的反编译（拿不到方法体）、动态脱壳、抓包（需要真机 + Frida）。
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
from collections import Counter
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile

router = APIRouter()

MAX_SIZE = 200 * 1024 * 1024
MAX_STRINGS_SCAN = 8 * 1024 * 1024  # 每个 dex 最多扫 8MB

# ── 特征 ──
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,150}")
DOMAIN_RE = re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|co|top|xyz|club|vip|cc|me|app|site|online|tech|info|biz|link)\b", re.I)
IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

SECRET_PATTERNS: list[tuple[str, bytes, str]] = [
    ("AWS Access Key", rb"AKIA[0-9A-Z]{16}", "critical"),
    ("AWS Secret", rb"(?i)aws.{0,20}['\"][0-9a-zA-Z/+=]{40}['\"]", "critical"),
    ("Google API Key", rb"AIza[0-9A-Za-z\-_]{35}", "critical"),
    ("Google OAuth", rb"[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com", "medium"),
    ("阿里云 AK", rb"LTAI[0-9A-Za-z]{12,20}", "critical"),
    ("腾讯云 SecretId", rb"AKID[0-9A-Za-z]{13,40}", "critical"),
    ("微信 AppSecret", rb"(?i)appsecret\s*[:=]\s*['\"]?[0-9a-f]{32}['\"]?", "critical"),
    ("私钥", rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical"),
    ("JWT", rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "medium"),
    ("OpenAI Key", rb"sk-[A-Za-z0-9]{20,}", "critical"),
    ("GitHub Token", rb"gh[pousr]_[A-Za-z0-9]{20,}", "critical"),
    ("Firebase URL", rb"[a-z0-9-]+\.firebaseio\.com", "medium"),
    ("OSS/COS Bucket", rb"[a-z0-9-]+\.(?:oss-[a-z0-9-]+|cos)\.[a-z0-9-]+\.(?:aliyuncs|myqcloud)\.com", "medium"),
]

SDK_SIGNATURES = {
    b"com/tencent/mm": "微信 SDK",
    b"com/alipay": "支付宝 SDK",
    b"com/umeng": "友盟统计",
    b"com/igexin": "个推",
    b"com/jpush": "极光推送",
    b"com/baidu/location": "百度定位",
    b"com/amap": "高德地图",
    b"com/bytedance": "字节 SDK",
    b"com/sina/weibo": "微博 SDK",
    b"com/facebook": "Facebook SDK",
    b"com/google/firebase": "Firebase",
    b"com/google/android/gms": "Google Play Services",
    b"com/bugly": "Bugly",
    b"com/tencent/bugly": "Bugly（腾讯）",
    b"org/apache/http": "Apache HTTP",
    b"okhttp3": "OkHttp",
    b"retrofit2": "Retrofit",
    b"io/reactivex": "RxJava",
    b"com/squareup/picasso": "Picasso",
    b"com/bumptech/glide": "Glide",
    b"com/scwang/smartrefresh": "SmartRefresh",
    b"cn/jpush": "极光推送",
    b"com/tencent/smtt": "腾讯 X5 内核",
    b"com/alibaba/wireless": "阿里无线",
    b"com/aliyun": "阿里云",
    b"com/tencent/tauth": "QQ 登录",
}

PACKERS = {
    b"libjiagu": "360 加固",
    b"libjiagu_art": "360 加固（ART）",
    b"libshella": "梆梆加固",
    b"libsecexe": "梆梆加固",
    b"libDexHelper": "顶象加固",
    b"libmobisec": "阿里聚安全",
    b"libtup": "腾讯乐固",
    b"libshellx": "腾讯乐固",
    b"libnesec": "网易易盾",
    b"libexec.so": "爱加密",
    b"libexecmain.so": "爱加密",
}

PINNING_HINTS = [
    b"certificatePinner", b"CertificatePinner", b"sha256/", b"X509TrustManager",
    b"SSLPeerUnverifiedException", b"TrustKit", b"network_security_config",
]

PERM_PREFIX = b"android.permission."


def _extract_strings(data: bytes, limit: int = MAX_STRINGS_SCAN) -> list[bytes]:
    """从二进制里抽可打印串。DEX/AXML 的字符串池都是连续可读文本，够用。"""
    blob = data[:limit]
    return re.findall(rb"[\x20-\x7e]{6,200}", blob)


def _is_noise(host: str) -> bool:
    """过滤掉常规噪声域名。"""
    h = host.lower()
    noise = (
        "schemas.android.com", "www.w3.org", "xml.org", "googleapis.com/auth",
        "example.com", "localhost", "googletagmanager.com", "google-analytics.com",
        "crashlytics.com", "gstatic.com", "apache.org", "json.org", "iana.org",
        "github.com/apache", "kotlinlang.org", "jetbrains.com", "oracle.com",
        "android.com", "developer.android.com",
    )
    if any(n in h for n in noise):
        return True
    # Java/Kotlin 包名会被域名正则误抓（androidx.core.app、java.io、kotlin.collections）
    # 用"包含"而不是"前缀"：DEX 里常见 Landroidx/core/app; 这类串，
    # 正则切出来的域名可能是 4androidx.core.app，前缀判断会漏。
    pkg_markers = (
        "androidx.", "kotlinx.", "kotlin.", "java.", "javax.", "dalvik.",
        "org.jetbrains.", "org.apache.", "org.json.", "org.intellij.",
        "com.google.android.", "com.android.", "android.", "dispatchers.io",
    )
    return any(m in h for m in pkg_markers)


def _norm_domain(d: str) -> str:
    d = d.lower().strip().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def analyze_apk(blob: bytes) -> dict[str, Any]:
    """纯静态解析 APK。"""
    if not zipfile.is_zipfile(io.BytesIO(blob)):
        raise ValueError("不是合法的 APK/ZIP")

    zf = zipfile.ZipFile(io.BytesIO(blob))
    names = zf.namelist()

    dex_files = [n for n in names if n.endswith(".dex")]
    so_files = [n for n in names if n.endswith(".so")]
    assets = [n for n in names if n.startswith("assets/")]

    strings: list[bytes] = []
    # 主要看 dex + Manifest（AXML 的字符串池里就有权限和 SDK 名）
    targets = dex_files + [n for n in names if n == "AndroidManifest.xml"]
    for n in targets:
        try:
            strings.extend(_extract_strings(zf.read(n)))
        except Exception:
            continue

    blob_all = b"\n".join(strings)

    # 域名 / URL
    # 按出现频次排序：一次性的工具链 URL 不该挤掉业务接口
    url_counter: Counter = Counter()
    for m in URL_RE.findall(blob_all):
        u = m.decode("utf-8", errors="replace")
        if not _is_noise(u):
            url_counter[u] += 1

    domains: Counter = Counter()
    for m in DOMAIN_RE.findall(blob_all):
        d = _norm_domain(m.decode("utf-8", errors="replace"))
        if len(d) > 6 and not _is_noise(d):
            domains[d] += 1

    ips = {m.decode() for m in IPV4_RE.findall(blob_all[: 2 * 1024 * 1024]) if not m.startswith(b"0.")}

    # 密钥
    secrets = []
    for label, pat, level in SECRET_PATTERNS:
        for m in re.findall(pat, blob_all):
            val = m.decode("utf-8", errors="replace")[:120]
            secrets.append({"type": label, "level": level, "match": val})
    # 去重
    seen = set()
    uniq_secrets = []
    for s in secrets:
        k = (s["type"], s["match"][:40])
        if k not in seen:
            seen.add(k)
            uniq_secrets.append(s)

    # 权限
    perms = sorted({
        m.decode("utf-8", errors="replace") for m in re.findall(rb"android\.permission\.[A-Z_]{4,60}", blob_all)
    })

    # SDK：DEX 里是 Lcom/tencent/mm/，AXML 字符串池里是 com.tencent.mm，两种都要认
    sdks = set()
    for sig, name in SDK_SIGNATURES.items():
        if sig in blob_all:
            sdks.add(name)
            continue
        dotted = sig.replace(b"/", b".")
        if dotted in blob_all:
            sdks.add(name)
    sdks = sorted(sdks)

    # 加固
    packers = sorted({
        label for sig, label in PACKERS.items()
        if any(sig.decode("utf-8", "ignore").lower() in n.lower() for n in so_files)
        or sig in blob_all
    })

    # pinning
    pin_hits = [h.decode() for h in PINNING_HINTS if h in blob_all]

    return {
        "type": "apk",
        "package_size": len(blob),
        "dex_count": len(dex_files),
        "native_libs": sorted({n.split("/")[-1] for n in so_files})[:30],
        "asset_count": len(assets),
        "urls": [u for u, _ in url_counter.most_common(40)],
        "domains": [{"domain": d, "hits": c} for d, c in domains.most_common(40)],
        "ips": sorted(ips)[:20],
        "secrets": uniq_secrets[:40],
        "permissions": perms,
        "dangerous_permissions": [p for p in perms if p.split(".")[-1] in {
            "READ_SMS", "SEND_SMS", "READ_CONTACTS", "WRITE_CONTACTS", "RECORD_AUDIO",
            "CAMERA", "ACCESS_FINE_LOCATION", "READ_PHONE_STATE", "READ_CALL_LOG",
            "WRITE_EXTERNAL_STORAGE", "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW",
            "READ_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES",
        }],
        "sdks": sdks,
        "packers": packers,
        "ssl_pinning_hints": pin_hits,
    }


def _parse_wxapkg(blob: bytes) -> list[tuple[str, bytes]]:
    """解析微信小程序包（wxapkg）。返回 [(路径, 内容)]。"""
    if len(blob) < 18 or blob[0] not in (0xBE, 0xBE):
        raise ValueError("不是合法的 wxapkg（magic 应为 0xBE）")

    # 头：magic(1) + info1(4) + index_len(4) + body_len(4) + ... + file_count(4)
    files: list[tuple[str, bytes]] = []

    def walk(off: int, depth: int = 0) -> None:
        if depth > 3 or off + 4 > len(blob):
            return
        try:
            (count,) = struct.unpack_from(">I", blob, off)
        except struct.error:
            return
        if count > 200000:
            return
        p = off + 4
        entries = []
        for _ in range(count):
            if p + 4 > len(blob):
                return
            (name_len,) = struct.unpack_from(">I", blob, p)
            p += 4
            if name_len > 4096 or p + name_len > len(blob):
                return
            name = blob[p:p + name_len].decode("utf-8", errors="replace")
            p += name_len
            if p + 8 > len(blob):
                return
            f_off, f_size = struct.unpack_from(">II", blob, p)
            p += 8
            entries.append((name, f_off, f_size))
        for name, f_off, f_size in entries:
            if f_off + f_size > len(blob):
                continue
            if name.endswith("/"):
                walk(f_off, depth + 1)
            else:
                files.append((name, blob[f_off:f_off + f_size]))

    # 跳过 14 字节头后是主索引
    walk(14)
    return files


def analyze_wxapkg(blob: bytes) -> dict[str, Any]:
    files = _parse_wxapkg(blob)
    if not files:
        raise ValueError("wxapkg 解析出 0 个文件，可能被加密或版本不支持")

    text_blob_parts: list[bytes] = []
    appids: set[str] = set()
    for name, content in files:
        if name.endswith((".js", ".json", ".wxml", ".wxss", ".html", ".txt")):
            text_blob_parts.append(content[:2 * 1024 * 1024])
        if name.endswith("app-config.json"):
            try:
                txt = content.decode("utf-8", errors="replace")
                for m in re.findall(r"\b(wx[0-9a-f]{16})\b", txt):
                    appids.add(m)
            except Exception:
                pass

    blob_all = b"\n".join(text_blob_parts)

    wx_url_counter: Counter = Counter()
    for m in URL_RE.findall(blob_all):
        u = m.decode("utf-8", "replace")
        if not _is_noise(u):
            wx_url_counter[u] += 1
    urls = [u for u, _ in wx_url_counter.most_common(40)]
    domains: Counter = Counter()
    for m in DOMAIN_RE.findall(blob_all):
        d = _norm_domain(m.decode("utf-8", "replace"))
        if len(d) > 6 and not _is_noise(d):
            domains[d] += 1

    secrets = []
    for label, pat, level in SECRET_PATTERNS:
        for m in re.findall(pat, blob_all):
            secrets.append({"type": label, "level": level, "match": m.decode("utf-8", "replace")[:120]})

    # 小程序特有：云开发环境 id、明文 appsecret
    for m in re.findall(rb"(?i)(?:env|envId)\s*[:=]\s*['\"]([a-z0-9-]{6,40})['\"]", blob_all):
        secrets.append({"type": "云开发环境 ID", "level": "medium", "match": m.decode("utf-8", "replace")})

    seen = set()
    uniq = []
    for s in secrets:
        k = (s["type"], s["match"][:40])
        if k not in seen:
            seen.add(k)
            uniq.append(s)

    return {
        "type": "wxapkg",
        "package_size": len(blob),
        "file_count": len(files),
        "appids": sorted(appids),
        "urls": urls,
        "domains": [{"domain": d, "hits": c} for d, c in domains.most_common(40)],
        "secrets": uniq[:40],
        "file_types": dict(Counter(("." + n.rsplit(".", 1)[-1]) if "." in n else "(无后缀)" for n, _ in files).most_common(10)),
    }


def _verdict(res: dict) -> dict[str, Any]:
    """把发现折成一句人话 + 风险计数。"""
    risks = []
    if res.get("secrets"):
        crit = [s for s in res["secrets"] if s["level"] == "critical"]
        if crit:
            risks.append(f"硬编码密钥 {len(crit)} 处（{crit[0]['type']} 等），可直接用于接管相关服务")
    if res.get("dangerous_permissions"):
        risks.append(f"危险权限 {len(res['dangerous_permissions'])} 个")
    if res.get("packers"):
        risks.append(f"已加固（{'、'.join(res['packers'])}），反编译受阻，需脱壳")
    if res.get("ssl_pinning_hints"):
        risks.append(f"疑似证书 pinning（{len(res['ssl_pinning_hints'])} 个特征），抓包需先绕过")
    if not res.get("ssl_pinning_hints") and res.get("type") == "apk":
        risks.append("未见 pinning 特征，抓包成功率较高")
    return {
        "risk_count": len(risks),
        "headline": risks[0] if risks else "未见明显问题",
        "risks": risks,
    }


@router.post("/mobile-scan")
async def mobile_scan(file: UploadFile = File(...)):
    """上传 APK / wxapkg 做静态分析。纯本地解析，不上传外网。"""
    name = (file.filename or "").lower()
    blob = await file.read()
    if len(blob) > MAX_SIZE:
        raise HTTPException(400, f"文件超过 {MAX_SIZE // 1024 // 1024}MB")
    if not blob:
        raise HTTPException(400, "空文件")

    try:
        if name.endswith(".apk") or blob[:2] == b"PK":
            res = analyze_apk(blob)
        elif name.endswith(".wxapkg") or blob[:1] == b"\xbe":
            res = analyze_wxapkg(blob)
        else:
            raise ValueError("认不出格式，支持 .apk 与 .wxapkg")
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(500, f"解析失败: {e}")

    res["filename"] = file.filename
    res.update(_verdict(res))
    res["note"] = (
        "静态分析只覆盖「包里有什么」，不能证明漏洞可利用；"
        "抓包与动态验证需真机 + 证书 pinning 绕过。"
    )
    return res


@router.get("/mobile-scan/rules")
def mobile_rules():
    return {
        "secret_patterns": [{"type": t, "level": lv} for t, _, lv in SECRET_PATTERNS],
        "sdk_signatures": len(SDK_SIGNATURES),
        "packers": sorted(set(PACKERS.values())),
        "supported": [".apk", ".wxapkg"],
        "limits": {"max_size_mb": MAX_SIZE // 1024 // 1024},
    }