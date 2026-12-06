from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.models.vuln_knowledge import VulnKnowledge

router = APIRouter()


class VulnSearch(BaseModel):
    keyword: str | None = None
    vendor: str | None = None
    severity: str | None = None
    has_poc: bool | None = None


@router.get("")
async def search_knowledge(
    keyword: str | None = None,
    q: str | None = None,
    vendor: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    # q 是别名：搜索框习惯用 ?q=，原来只认 keyword，
    # 传 q 时会被静默忽略，返回全量 —— 用户以为搜到了其实没过滤。
    keyword = keyword or q
    query = select(VulnKnowledge).order_by(VulnKnowledge.updated_at.desc()).limit(limit)
    if keyword:
        esc_kw = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        # 只搜标题会漏掉正文：知识库的价值主要在描述和修复方案里，
        # 用户搜「SQL 注入」却搜不到一条描述了 SQL 注入的条目。
        from sqlalchemy import or_

        _like = f"%{esc_kw}%"
        _conds = [VulnKnowledge.title.ilike(_like)]
        for _col in ("description", "solution"):
            if hasattr(VulnKnowledge, _col):
                _conds.append(getattr(VulnKnowledge, _col).ilike(_like))
        query = query.where(or_(*_conds))
    if vendor:
        esc_vd = vendor.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(VulnKnowledge.affected_vendor.ilike(f"%{esc_vd}%"))
    if severity:
        query = query.where(VulnKnowledge.severity == severity)

    result = await db.execute(query)
    items = result.scalars().all()
    return {"items": [
        {
            "id": v.id, "cve_id": v.cve_id, "cnvd_id": v.cnvd_id, "title": v.title,
            "severity": v.severity, "cvss_score": float(v.cvss_score) if v.cvss_score else None,
            "affected_software": v.affected_software, "affected_vendor": v.affected_vendor,
            "weapon_stage": v.weapon_stage, "has_poc": v.has_poc, "has_exp": v.has_exp,
            "tags": v.tags, "published_at": v.published_at.isoformat() if v.published_at else None,
        }
        for v in items
    ]}


class KnowledgeCreate(BaseModel):
    cve_id: str | None = None
    cnvd_id: str | None = None
    title: str
    severity: str = "medium"
    cvss_score: float | None = None
    description: str | None = None
    solution: str | None = None
    affected_software: str | None = None
    affected_vendor: str | None = None
    affected_versions: str | None = None
    vuln_type: str | None = None
    weapon_stage: str | None = None
    has_poc: bool = False
    has_exp: bool = False
    tags: list | None = None
    fingerprints: list | None = None


@router.get("/{knowledge_id}")
async def get_knowledge(knowledge_id: int, db: AsyncSession = Depends(get_db)):
    """单条知识详情。之前只有列表和创建，从列表点进去是 404。"""
    item = await db.get(VulnKnowledge, knowledge_id)
    if not item:
        raise HTTPException(404, "知识条目不存在")
    return {
        "id": item.id,
        "title": item.title,
        "vuln_type": getattr(item, "vuln_type", None),
        "severity": getattr(item, "severity", None),
        "description": getattr(item, "description", None),
        "solution": getattr(item, "solution", None),
        "references": getattr(item, "references", None),
        "created_at": item.created_at.isoformat() if getattr(item, "created_at", None) else None,
    }


@router.post("")
async def create_knowledge(req: KnowledgeCreate, request: Request, db: AsyncSession = Depends(get_db)):
    if request.state.role not in ("admin", "leader"):
        raise HTTPException(403, "仅管理员/组长可添加漏洞情报")
    vuln = VulnKnowledge(**req.model_dump(exclude_unset=True))
    db.add(vuln)
    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"id": vuln.id, "title": vuln.title}


@router.delete("/{knowledge_id}")
async def delete_knowledge(knowledge_id: int, request: Request, db: AsyncSession = Depends(get_db)):
    """删除知识条目。

    之前只有增和查，没有删 —— 情报录入错了只能一直挂着，
    时间长了库里全是脏数据，搜出来还干扰判断。
    """
    if getattr(request.state, "role", "") not in ("admin", "manager", "leader"):
        raise HTTPException(403, "需要管理员或组长权限")

    item = await db.get(VulnKnowledge, knowledge_id)
    if not item:
        raise HTTPException(404, "知识条目不存在")
    await db.delete(item)
    await db.commit()
    return {"status": "deleted", "id": knowledge_id}


@router.post("/fetch-nvd")
async def trigger_nvd_fetch(request: Request):
    if request.state.role not in ("admin", "leader"):
        raise HTTPException(403, "仅管理员/组长可触发")

    from backend.config import get_settings
    s = get_settings()
    if not s.llm_api_key:
        try:
            from backend.database_sync import SyncSession
            from backend.models.operational import SystemSetting
            with SyncSession() as db:
                result = db.execute(SystemSetting.__table__.select().where(SystemSetting.__table__.c.key == "nvd_api_key"))
                row = result.first()
                if not row or not row.value:
                    raise HTTPException(400, "请先在 设置→系统配置 中配置 NVD API Key")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(400, "请先配置 NVD API Key")

    from backend.tasks.scan_worker import sync_vulnerability_intel
    sync_vulnerability_intel.delay()
    return {"status": "triggered", "message": "NVD 抓取任务已提交后台执行，请稍后刷新查看"}


@router.post("/fetch-cnvd")
async def trigger_cnvd_fetch(request: Request):
    if request.state.role not in ("admin", "leader"):
        raise HTTPException(403, "仅管理员/组长可触发")
    from backend.tasks.scan_worker import sync_vulnerability_intel
    sync_vulnerability_intel.delay()
    return {"status": "triggered", "added": 0, "message": "CNVD 抓取任务已提交后台执行"}
