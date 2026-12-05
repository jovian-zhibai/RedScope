"""AI 应用暴露面检测。

2026 年最常见的一类暴露：Ollama / Langflow / Open WebUI / Qdrant 这类
AI 服务默认不设认证，端口一开就是"裸奔"。传统资产测绘的指纹库大多还没收录它们。

本模块只做两件事：TCP 连通性 + HTTP GET 特征匹配，不发任何 payload、不写数据。
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()

# 一眼能认出来的特征：(服务名, 端口, 路径, 匹配方式, 特征, 风险说明, 等级)
SIGNATURES: list[dict[str, Any]] = [
    {
        "name": "Ollama", "port": 11434, "path": "/", "type": "body",
        "pattern": "Ollama is running", "level": "critical",
        "risk": "无认证。可以拉取/删除模型，部分版本可通过 Modelfile 触发文件读取。",
        "verify": "/api/tags",
    },
    {
        "name": "Ollama API", "port": 11434, "path": "/api/tags", "type": "json_key",
        "pattern": "models", "level": "critical",
        "risk": "模型列表可直接读取，确认无认证。",
        "verify": None,
    },
    {
        "name": "Langflow", "port": 7860, "path": "/", "type": "title",
        "pattern": "Langflow", "level": "high",
        "risk": "默认无认证，可读流程、可执行工作流（部分节点能跑代码）。",
        "verify": "/api/v1/flows/",
    },
    {
        "name": "Flowise", "port": 3000, "path": "/", "type": "title",
        "pattern": "Flowise", "level": "high",
        "risk": "默认无认证，流程与凭据可读。",
        "verify": "/api/v1/chatflows",
    },
    {
        "name": "Open WebUI", "port": 8080, "path": "/", "type": "title",
        "pattern": "Open WebUI", "level": "high",
        "risk": "首次访问可注册管理员，等于接管。",
        "verify": "/api/config",
    },
    {
        "name": "Open WebUI (3000)", "port": 3000, "path": "/", "type": "title",
        "pattern": "Open WebUI", "level": "high",
        "risk": "同上，换个端口的常见部署。",
        "verify": None,
    },
    {
        "name": "Qdrant", "port": 6333, "path": "/", "type": "json_key",
        "pattern": "qdrant", "level": "high",
        "risk": "向量库无认证，集合与向量数据可读可删。",
        "verify": "/collections",
    },
    {
        "name": "Weaviate", "port": 8080, "path": "/v1/meta", "type": "json_key",
        "pattern": "version", "level": "medium",
        "risk": "默认无认证，schema 与对象可读。",
        "verify": "/v1/schema",
    },
    {
        "name": "vLLM", "port": 8000, "path": "/v1/models", "type": "json_key",
        "pattern": "object", "level": "high",
        "risk": "模型 API 无认证，可无限调用（烧钱/滥用）。",
        "verify": None,
    },
    {
        "name": "Text Generation Inference", "port": 8080, "path": "/info", "type": "json_key",
        "pattern": "model_id", "level": "medium",
        "risk": "HF TGI，/info 泄露模型与版本。",
        "verify": "/v1/models",
    },
    {
        "name": "LocalAI", "port": 8080, "path": "/readyz", "type": "body",
        "pattern": "ready", "level": "medium",
        "risk": "本地模型网关，默认无认证。",
        "verify": "/v1/models",
    },
    {
        "name": "ComfyUI", "port": 8188, "path": "/", "type": "body",
        "pattern": "ComfyUI", "level": "medium",
        "risk": "绘图工作流，可读节点、可提交任务（部分节点能读写文件）。",
        "verify": "/system_stats",
    },
    {
        "name": "Stable Diffusion WebUI", "port": 7860, "path": "/", "type": "title",
        "pattern": "Stable Diffusion", "level": "medium",
        "risk": "默认无认证，可调 API 消耗算力。",
        "verify": "/sdapi/v1/options",
    },
    {
        "name": "Dify", "port": 80, "path": "/console/signin", "type": "title",
        "pattern": "Dify", "level": "medium",
        "risk": "确认是 Dify；/console 可尝试默认口令。",
        "verify": None,
    },
    {
        "name": "AnythingLLM", "port": 3001, "path": "/", "type": "title",
        "pattern": "AnythingLLM", "level": "medium",
        "risk": "默认无认证时可读工作区与文档。",
        "verify": "/api/v1/auth",
    },
    {
        "name": "LibreChat", "port": 3080, "path": "/", "type": "title",
        "pattern": "LibreChat", "level": "medium",
        "risk": "多模型前端，配置泄露 API Key。",
        "verify": "/api/config",
    },
    {
        "name": "Milvus (metrics)", "port": 9091, "path": "/metrics", "type": "body",
        "pattern": "milvus", "level": "low",
        "risk": "指标端点暴露版本与运行状态。",
        "verify": None,
    },
    {
        "name": "Chroma", "port": 8000, "path": "/api/v1/heartbeat", "type": "body",
        "pattern": "nanosecond", "level": "high",
        "risk": "向量库无认证，集合可读可删。",
        "verify": "/api/v1/collections",
    },
]

# 常见候选端口（用户不指定时用这批）
DEFAULT_PORTS = sorted({s["port"] for s in SIGNATURES})


class ScanRequest(BaseModel):
    targets: list[str] = Field(..., description='形如 ["10.0.0.5:11434", "10.0.0.6"]；不带端口则跑默认端口集')
    timeout: float = 5.0
    concurrency: int = 20


def _split(target: str) -> tuple[str, int | None]:
    if ":" in target and not target.count(":") > 1:
        h, p = target.rsplit(":", 1)
        return h, int(p)
    return target, None


async def _probe(client: httpx.AsyncClient, host: str, port: int, sig: dict) -> dict | None:
    url = f"http://{host}:{port}{sig['path']}"
    try:
        r = await asyncio.wait_for(client.get(url, follow_redirects=True), timeout=client.timeout.read)
    except Exception:
        return None
    if r.status_code >= 400:
        return None
    text = r.text[:8000]
    hit = False
    if sig["type"] == "body":
        hit = sig["pattern"].lower() in text.lower()
    elif sig["type"] == "title":
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        hit = bool(m and sig["pattern"].lower() in m.group(1).lower())
    elif sig["type"] == "json_key":
        hit = sig["pattern"] in text
    if not hit:
        return None
    return {
        "host": host,
        "port": port,
        "service": sig["name"],
        "level": sig["level"],
        "risk": sig["risk"],
        "evidence": text[:200].replace("\n", " "),
        "url": url,
        "verify_path": sig.get("verify"),
        "server": r.headers.get("server", ""),
        "matched_by": sig["type"],
    }


@router.post("/ai-scan")
async def ai_scan(req: ScanRequest):
    """探测目标上暴露的 AI 服务。

    只发 HTTP GET，不写数据、不执行命令。结果里的 `verify_path` 是建议下一步人工确认的路径。
    """
    tasks = []
    seen: set[tuple[str, int, str]] = set()
    async with httpx.AsyncClient(
        timeout=req.timeout,
        verify=False,
        headers={"User-Agent": "RedScope-AI-Scanner/1.0"},
        limits=httpx.Limits(max_connections=req.concurrency),
    ) as client:
        for t in req.targets:
            host, port = _split(t)
            ports = [port] if port else DEFAULT_PORTS
            for p in ports:
                for sig in SIGNATURES:
                    if sig["port"] != p:
                        continue
                    key = (host, p, sig["name"])
                    if key in seen:
                        continue
                    seen.add(key)
                    tasks.append(_probe(client, host, p, sig))
        results = [r for r in await asyncio.gather(*tasks) if r]

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    results.sort(key=lambda x: (order.get(x["level"], 9), x["host"], x["port"]))
    return {
        "total": len(results),
        "by_level": {
            lv: sum(1 for r in results if r["level"] == lv)
            for lv in ("critical", "high", "medium", "low")
        },
        "items": results,
        "warning": "仅限已获书面授权的目标。命中是线索，不是结论——请按 verify_path 人工确认。",
    }


@router.get("/ai-scan/signatures")
def ai_signatures():
    """列出指纹库，方便对照和扩展。"""
    return {
        "count": len(SIGNATURES),
        "default_ports": DEFAULT_PORTS,
        "items": [{k: s[k] for k in ("name", "port", "path", "level", "risk")} for s in SIGNATURES],
    }
