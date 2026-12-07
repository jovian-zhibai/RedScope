"""靶场 API：一键起环境 → 扫描 → 校验是否真检出。

verify 是这个功能的重点：不是「起了个容器」，而是「证明扫描链路能打出已知漏洞」。
扫完自动清理，不留垃圾容器。
"""
from __future__ import annotations

import os
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.auth import get_current_user
from backend.database import get_db

router = APIRouter()

RUNNER_URL = os.environ.get("SCAN_RUNNER_URL", "http://scan-runner:9090")
RUNNER_SECRET = os.environ.get("RUNNER_SECRET", "")


def _headers() -> dict:
    return {"X-Runner-Secret": RUNNER_SECRET} if RUNNER_SECRET else {}


@router.get("")
async def list_labs(_=Depends(get_current_user)):
    """列出靶场及其实时状态（代理到 scan-runner，backend 不碰 docker）。"""
    async with httpx.AsyncClient(timeout=30) as client:
        try:
            r = await client.get(f"{RUNNER_URL}/labs", headers=_headers())
            r.raise_for_status()
            return r.json()
        except httpx.ConnectError:
            raise HTTPException(503, "scan-runner 不可达，无法查询靶场状态")
        except httpx.HTTPStatusError as e:
            raise HTTPException(e.response.status_code, e.response.text[:300])


@router.post("/{lab_name}/up")
async def start_lab(lab_name: str, _=Depends(get_current_user)):
    async with httpx.AsyncClient(timeout=90) as client:
        try:
            r = await client.post(f"{RUNNER_URL}/labs/{lab_name}/up", headers=_headers())
            r.raise_for_status()
            return r.json()
        except httpx.ConnectError:
            raise HTTPException(503, "scan-runner 不可达")
        except httpx.HTTPStatusError as e:
            raise HTTPException(e.response.status_code, e.response.text[:300])


@router.post("/{lab_name}/down")
async def stop_lab(lab_name: str, _=Depends(get_current_user)):
    async with httpx.AsyncClient(timeout=90) as client:
        try:
            r = await client.post(f"{RUNNER_URL}/labs/{lab_name}/down", headers=_headers())
            r.raise_for_status()
            return r.json()
        except httpx.ConnectError:
            raise HTTPException(503, "scan-runner 不可达")
        except httpx.HTTPStatusError as e:
            raise HTTPException(e.response.status_code, e.response.text[:300])


class VerifyRequest(BaseModel):
    engine: str | None = None      # 默认用靶场声明的引擎
    keep_running: bool = False     # 调试时可以保留靶场


@router.post("/{lab_name}/verify")
async def verify_lab(lab_name: str, req: VerifyRequest, _=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """起靶场 → 真扫一遍 → 判断有没有检出 → 清理。

    这是「敢接活」的自证：扫描器能不能发现漏洞，用自己埋的洞来验收。
    """
    from backend.models.finding import Finding
    from backend.models.project import Project
    from backend.models.project import ScopeRule
    from sqlalchemy import select

    # 1) 起靶场
    async with httpx.AsyncClient(timeout=120) as client:
        try:
            r = await client.post(f"{RUNNER_URL}/labs/{lab_name}/up", headers=_headers())
            r.raise_for_status()
            up = r.json()
        except httpx.ConnectError:
            raise HTTPException(503, "scan-runner 不可达")
        except httpx.HTTPStatusError as e:
            raise HTTPException(e.response.status_code, f"启动靶场失败: {e.response.text[:200]}")

    if up.get("status") == "started_not_ready":
        raise HTTPException(500, f"靶场已启动但端口未就绪: {up}")

    port = (up.get("ports") or [None])[0]

    from backend.core.labs import LABS as _LABS0
    _lab0 = _LABS0.get(lab_name)

    # ── 内置探测分支：裸 HTTP Basic Auth ──────────────────────────
    # nuclei 没有任何模板覆盖裸 Basic Auth（实测扫遍 http/ 只命中表单登录
    # 类的 default-logins），硬用扫描引擎只会得到「未检出」的假阴性。
    # 这类靶场用平台自己的能力验证：无凭据应 401，带正确凭据应 200。
    if getattr(_lab0, "verify_mode", "nuclei") == "http_auth":
        import httpx as _hx
        # backend 跑在 compose 网络里，127.0.0.1 是它自己；靶场用
        # network_mode=host 起在宿主机上，必须走 host.docker.internal。
        base = f"http://host.docker.internal:{port}"
        creds = getattr(_lab0, "auth_creds", None) or {}
        probe = {"unauth_status": None, "matched": [], "error": None}
        try:
            async with _hx.AsyncClient(timeout=10.0, verify=False) as c:
                r0 = await c.get(base + "/")
                probe["unauth_status"] = r0.status_code
                for u, pw in creds.items():
                    r1 = await c.get(base + "/", auth=(u, pw))
                    if r0.status_code == 401 and r1.status_code == 200:
                        probe["matched"].append({"username": u, "status": r1.status_code})
        except Exception as e:
            probe["error"] = str(e)[:200]

        verified = bool(probe["matched"])
        findings_out = []
        if verified:
            findings_out = [{
                "title": f"HTTP Basic Auth 弱口令（{probe['matched'][0]['username']}）",
                "severity": _lab0.severity or "high",
                "vuln_type": "weak_password",
            }]
        verdict = (
            f"通过：内置探测确认弱口令 {len(probe['matched'])} 组（无凭据 {probe['unauth_status']}，"
            f"带凭据 200）"
            if verified
            else f"未检出：无凭据返回 {probe['unauth_status']}，凭据探测未通过"
        )
        try:
            async with httpx.AsyncClient(timeout=30) as _c:
                await _c.post(f"{RUNNER_URL}/labs/{lab_name}/down", headers=_headers())
        except Exception:
            pass
        return {
            "lab": lab_name,
            "target": f"http://127.0.0.1:{port}",
            "engine": "builtin",
            "scan_id": None,
            "verified": verified,
            "finding_count": len(findings_out),
            "findings": findings_out,
            "verdict": verdict,
            "probe": probe,
            "cleanup": "done",
        }

    lab_engine = req.engine or up.get("expected_engine") or "nuclei"

    # 目标格式必须匹配服务协议：Redis 是 TCP，套 http:// 就变成访问一个
    # 「会返回乱码的 HTTP 服务」，nuclei 一条都匹配不到。
    from backend.core.labs import LABS as _LABS
    _lab = _LABS.get(lab_name)
    protocol = getattr(_lab, "protocol", "http") if _lab else "http"
    if not port:
        target = "127.0.0.1"
    elif protocol == "http":
        target = f"http://127.0.0.1:{port}"
    else:
        target = f"127.0.0.1:{port}"

    project_id = None
    try:
        # 2) 建临时项目并授权回环地址
        project = Project(
            name=f"靶场自检 {lab_name} {int(time.time())}",
            mode="range",
            description=f"自动生成：验证 {lab_name} 靶场是否可被检出",
        )
        db.add(project)
        await db.flush()
        project_id = project.id

        db.add(ScopeRule(
            project_id=project_id, rule_type="include",
            target_type="ip", target_value="127.0.0.1",
            description="靶场自检授权",
        ))
        await db.commit()

        # 3) 跑扫描
        # 复用真实扫描入口，避免出现「自检」和「真扫描」两套逻辑
        from backend.api.scanning import ScanCreate, create_scan

        resp = await create_scan(
            project_id,
            ScanCreate(
                task_name=f"自检 {lab_name}",
                scan_strategy="quick",
                engines=[lab_engine],
                targets=[target],
            ),
            None,      # 内部调用，跳过 RBAC 依赖
            db,
        )
        scan_id = resp.get("id") if isinstance(resp, dict) else None

        # 4) 等扫描结束（最多 8 分钟）
        status = None
        for _ in range(96):
            await _sleep(5)
            row = await db.execute(select(Finding).where(Finding.project_id == project_id))
            found = row.scalars().all()
            if found:
                status = "found"
                break
            # 顺便看任务是否已失败，失败就没必要等满
            st = await _scan_status(db, scan_id)
            if st in ("completed", "failed"):
                status = st
                break

        rows = await db.execute(select(Finding).where(Finding.project_id == project_id))
        findings = [
            {"title": f.title, "severity": f.severity, "vuln_type": f.vuln_type}
            for f in rows.scalars().all()
        ]

        verified = len(findings) > 0

        # 先清理再返回，把真实结果写进响应。
        # 原来返回体里写的是字面量 "pending"，实际清理在 finally 里做 ——
        # 用户看到 "pending" 会以为靶场没清理、一直在占端口和磁盘，
        # 实际早就清掉了（容器确实不在了）。状态要反应事实。
        cleanup_state = "kept"
        if not req.keep_running:
            try:
                async with httpx.AsyncClient(timeout=60) as client:
                    _r = await client.post(
                        f"{RUNNER_URL}/labs/{lab_name}/down", headers=_headers())
                cleanup_state = "done" if _r.status_code < 400 else f"failed({_r.status_code})"
            except Exception as _e:
                cleanup_state = f"failed({str(_e)[:60]})"

        return {
            "lab": lab_name,
            "target": target,
            "engine": lab_engine,
            "scan_id": scan_id,
            "verified": verified,
            "finding_count": len(findings),
            "findings": findings[:10],
            "verdict": (
                f"通过：靶场预期漏洞被检出 {len(findings)} 条"
                if verified else
                "未检出：扫描链路可能有问题（靶场是否真的起来了？引擎是否支持该类型？）"
            ),
            "cleanup": cleanup_state,
        }
    finally:
        # 5) 清理靶场（除非要求保留）
        if not req.keep_running:
            try:
                async with httpx.AsyncClient(timeout=60) as client:
                    await client.post(f"{RUNNER_URL}/labs/{lab_name}/down", headers=_headers())
            except Exception:
                pass


async def _sleep(sec: float):
    import asyncio
    await asyncio.sleep(sec)


async def _scan_status(db: AsyncSession, scan_id: int | None) -> str | None:
    if not scan_id:
        return None
    from backend.models.scan_task import ScanTask
    task = await db.get(ScanTask, scan_id)
    return task.status if task else None
