"""API 业务逻辑漏洞检测：多身份横向对比。

通用 DAST 测不出 OWASP API Top 10 的前两名（BOLA 对象级越权 / BFLA 功能级越权），
因为它们不是"payload 长得坏"，而是"这个身份不该看到这条数据"。
唯一可靠的判据是：同一个请求，换一个身份的凭据再发一次，看返回差在哪。

本模块做的事情很窄：并发发出 N 个请求，比对状态码与响应体，给出**疑似**结论。
结论永远只是线索——越权必须由人确认"这条数据本来属于谁"。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()

# 云元数据与本地管理口：这类地址不该由平台代发请求
BLOCKED_HOSTS = {
    "169.254.169.254", "metadata.google.internal", "100.100.100.200",
    "fd00:ec2::254", "localhost", "127.0.0.1", "0.0.0.0", "::1",
}
BLOCKED_CIDRS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

MAX_BODY_PREVIEW = 1200
SENSITIVE_HEADER = re.compile(r"(authorization|cookie|token|key|secret)", re.I)


class Identity(BaseModel):
    label: str = Field(..., description="身份名称，例如「普通用户A」「管理员」")
    headers: dict[str, str] = Field(default_factory=dict, description="该身份专属的请求头")


class DiffRequest(BaseModel):
    url: str
    method: str = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    identities: list[Identity]
    timeout: float = 8.0
    follow_redirects: bool = False
    keyword: str = Field("", description="可选：只关心响应里是否出现某个字段/值，例如 \"phone\"")


def _check_target(url: str) -> tuple[bool, str]:
    try:
        u = urlparse(url)
    except Exception:
        return False, "URL 解析失败"
    if u.scheme not in ("http", "https"):
        return False, "只支持 http/https"
    host = (u.hostname or "").lower()
    if not host:
        return False, "缺少主机名"
    if host in BLOCKED_HOSTS:
        return False, f"{host} 属于本机/云元数据地址，平台不代发"
    try:
        ip = ipaddress.ip_address(host)
        for cidr in BLOCKED_CIDRS:
            if ip in cidr:
                return False, f"{host} 属于 {cidr}，平台不代发"
    except ValueError:
        pass  # 域名，放行
    return True, ""


def _mask_headers(h: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in h.items():
        out[k] = (v[:8] + "***") if SENSITIVE_HEADER.search(k) and len(v) > 8 else v
    return out


def _hash_body(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _extract_ids(text: str) -> list[str]:
    """从响应里抠出像 id 的字段值，用于跨身份比对。"""
    ids = re.findall(r'"(?:id|userId|user_id|uid|accountId)"\s*:\s*"?([\w-]{1,40})"?', text)
    return list(dict.fromkeys(ids))[:10]


def _verdict(results: list[dict], keyword: str) -> dict[str, Any]:
    codes = [r["status"] for r in results]
    hashes = [r["body_hash"] for r in results]
    n = len(results)

    ok = [r for r in results if 200 <= r["status"] < 300]
    denied = [r for r in results if r["status"] in (401, 403)]
    same_body = len(set(hashes)) == 1

    if len(denied) == n:
        return {"verdict": "all_denied", "confidence": "info",
                "explain": "所有身份都被拒绝（401/403）。接口有鉴权，但也要确认是否该有身份能访问。"}
    if denied and ok and same_body:
        return {"verdict": "bfla_protected", "confidence": "info",
                "explain": f"{len(ok)} 个身份可访问、{len(denied)} 个被拒，且返回内容一致——权限分层看起来是生效的。"}
    if denied and ok and not same_body:
        return {"verdict": "review", "confidence": "low",
                "explain": f"部分身份可访问但内容不同（{len(ok)} 通过 / {len(denied)} 被拒）。可能正常，也可能低权限身份读到了不该看的数据，需要人工确认数据归属。"}
    if len(ok) == n and same_body:
        return {"verdict": "identical", "confidence": "medium",
                "explain": "所有身份返回完全一致。若这接口本该按用户隔离数据，说明**没有做对象级授权**——任何一个登录用户都能看到同样的内容。"}
    if len(ok) == n and not same_body:
        # 所有身份都能访问，且内容各不相同 → 最典型的 BOLA 疑似
        detail = "所有身份都返回 200，但响应体各不相同。"
        if keyword:
            hits = [r["label"] for r in results if keyword and keyword in r["body"]]
            if hits:
                detail += f"字段 `{keyword}` 在 {len(hits)} 个身份的响应里都出现。"
        return {"verdict": "bola_suspect", "confidence": "high",
                "explain": detail + "如果这几个身份本不该互相看到对方的数据，这就是对象级越权（BOLA）。确认方法：把 A 的资源 id 用 B 的凭据请求，看 B 是否拿到 A 的数据。"}
    if any(c >= 500 for c in codes):
        return {"verdict": "server_error", "confidence": "low",
                "explain": "有身份触发 5xx，接口对异常输入处理不当，也可能是可利用的信息泄露点。"}
    return {"verdict": "unknown", "confidence": "low", "explain": "结果不典型，建议人工看响应体差异。"}


@router.post("/api-diff")
async def api_diff(req: DiffRequest):
    """多身份对比：同一请求，换不同凭据发一遍，比对返回差异。"""
    ok, err = _check_target(req.url)
    if not ok:
        return {"error": err, "results": []}
    if len(req.identities) < 2:
        return {"error": "至少需要两个身份才能对比", "results": []}
    if len(req.identities) > 8:
        return {"error": "一次最多 8 个身份", "results": []}

    results: list[dict] = []
    async with httpx.AsyncClient(timeout=req.timeout, verify=False, follow_redirects=req.follow_redirects) as client:
        for ident in req.identities:
            hdrs = {**req.headers, **ident.headers}
            try:
                r = await client.request(
                    req.method.upper(), req.url,
                    headers=hdrs,
                    content=req.body.encode() if req.body else None,
                )
                text = r.text[:20000]
                results.append({
                    "label": ident.label,
                    "status": r.status_code,
                    "length": len(r.content),
                    "body_hash": _hash_body(text),
                    "body": text[:MAX_BODY_PREVIEW],
                    "ids": _extract_ids(text),
                    "content_type": r.headers.get("content-type", ""),
                    "sent_headers": _mask_headers(ident.headers),
                })
            except Exception as e:
                results.append({
                    "label": ident.label, "status": 0, "length": 0,
                    "body_hash": "", "body": f"请求失败: {e}", "ids": [],
                    "content_type": "", "sent_headers": _mask_headers(ident.headers),
                })

    # 跨身份出现过的 id，用来提示"谁看到了谁的数据"
    id_owner: dict[str, list[str]] = {}
    for r in results:
        for i in r["ids"]:
            id_owner.setdefault(i, []).append(r["label"])
    shared_ids = {k: v for k, v in id_owner.items() if len(v) > 1}

    v = _verdict(results, req.keyword)
    return {
        "url": req.url,
        "method": req.method.upper(),
        "identities": len(results),
        **v,
        "shared_ids": shared_ids,
        "results": results,
        "note": "结论是线索不是定论。越权判定必须由人确认「这条数据本来属于谁」。",
    }


@router.get("/api-diff/rules")
def api_diff_rules():
    return {
        "checks": [
            {"id": "bola", "name": "对象级越权 (BOLA)", "how": "换身份访问同一个资源 id，看是否拿到别人的数据"},
            {"id": "bfla", "name": "功能级越权 (BFLA)", "how": "低权限身份访问管理员接口，看是否被拒"},
            {"id": "authz_matrix", "name": "授权矩阵", "how": "N 个身份 × M 个接口，标出每个格子的可访问性"},
        ],
        "blocked_hosts": sorted(BLOCKED_HOSTS),
        "max_identities": 8,
        "note": "平台只做对比与取证，不自动判定越权；云元数据与回环地址禁止代发。",
    }