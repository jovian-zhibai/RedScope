from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, select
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
    source: str | None = None,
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
    if source == "cnvd":
        # CNVD 里既有真实条目也有内置样例，界面上是一个来源选项
        query = query.where(VulnKnowledge.source.in_(["cnvd", "cnvd_import", "cnvd_sample"]))
    elif source == "manual":
        # 手动录入的条目 source 是空的，用 manual 这个别名筛出来
        query = query.where(VulnKnowledge.source.is_(None))
    elif source:
        query = query.where(VulnKnowledge.source == source)

    result = await db.execute(query)
    items = result.scalars().all()

    # 总数单独查：前端分页在本地做，不给出 total 的话「共 N 条」只等于当前这一页，
    # 库里第 51 条之后永远看不到（实测 101 条只显示 50 条）。
    total = await db.scalar(select(func.count()).select_from(VulnKnowledge)) or 0

    return {"total": total, "limit": limit, "items": [
        {
            "id": v.id, "cve_id": v.cve_id, "cnvd_id": v.cnvd_id, "title": v.title,
            "severity": v.severity, "cvss_score": float(v.cvss_score) if v.cvss_score else None,
            "affected_software": v.affected_software, "affected_vendor": v.affected_vendor,
            "weapon_stage": v.weapon_stage, "has_poc": v.has_poc, "has_exp": v.has_exp,
            # 来源必须给出来：NVD 和 CNVD 的条目在列表里长得一样，
            # 不标来源用户根本分不清这两条是哪来的。
            "source": v.source,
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
    # 必须显式 selectinload：异步 session 里访问懒加载关系会抛
    # MissingGreenlet（detail 里读 item.pocs 直接 500）。
    from sqlalchemy.orm import selectinload
    result = await db.execute(
        select(VulnKnowledge)
        .options(selectinload(VulnKnowledge.pocs))
        .where(VulnKnowledge.id == knowledge_id)
    )
    item = result.scalar_one_or_none()
    if not item:
        raise HTTPException(404, "知识条目不存在")
    return {
        "id": item.id,
        "cve_id": item.cve_id,
        "cnvd_id": item.cnvd_id,
        "cnnvd_id": item.cnnvd_id,
        "other_ids": item.other_ids,
        "title": item.title,
        "vuln_type": item.vuln_type,
        "severity": item.severity,
        "cvss_score": float(item.cvss_score) if item.cvss_score else None,
        "description": item.description,
        "solution": item.solution,
        "affected_vendor": item.affected_vendor,
        "affected_software": item.affected_software,
        "affected_versions": item.affected_versions,
        "fingerprints": item.fingerprints,
        "weapon_stage": item.weapon_stage,
        "has_poc": item.has_poc,
        "has_exp": item.has_exp,
        "exploit_public": item.exploit_public,
        "patch_available": item.patch_available,
        "patch_url": item.patch_url,
        "references": item.references,
        "tags": item.tags,
        "source": item.source,
        "published_at": item.published_at.isoformat() if item.published_at else None,
        "created_at": item.created_at.isoformat() if item.created_at else None,
        "updated_at": item.updated_at.isoformat() if item.updated_at else None,
        "pocs": [
            {"id": p.id, "name": p.name, "poc_type": p.poc_type, "verified": p.verified, "source_url": p.source_url}
            for p in (item.pocs or [])
        ],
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


@router.put("/{knowledge_id}")
async def update_knowledge(knowledge_id: int, req: KnowledgeCreate, request: Request, db: AsyncSession = Depends(get_db)):
    """编辑情报。

    NVD 同步进来的条目只有描述和 CVSS，修复建议是空的 —— 而被动匹配会把
    这条建议复制到漏洞里。没有编辑接口的话，用户看到「请自行补写」也无从下手。
    """
    if request.state.role not in ("admin", "leader"):
        raise HTTPException(403, "仅管理员/组长可编辑漏洞情报")

    item = await db.get(VulnKnowledge, knowledge_id)
    if not item:
        raise HTTPException(404, "知识条目不存在")

    data = req.model_dump(exclude_unset=True)
    for field, value in data.items():
        setattr(item, field, value)
    await db.flush()
    await db.commit()
    return {"id": item.id, "title": item.title}


@router.delete("/{knowledge_id}")
async def delete_knowledge(knowledge_id: int, request: Request, force: bool = False, db: AsyncSession = Depends(get_db)):
    """删除知识条目。

    之前只有增和查，没有删 —— 情报录入错了只能一直挂着，
    时间长了库里全是脏数据，搜出来还干扰判断。
    """
    if getattr(request.state, "role", "") not in ("admin", "manager", "leader"):
        raise HTTPException(403, "需要管理员或组长权限")

    item = await db.get(VulnKnowledge, knowledge_id)
    if not item:
        raise HTTPException(404, "知识条目不存在")

    # 已经被被动匹配引用过的情报不能直接删：findings.vuln_knowledge_id 有外键，
    # 之前直接 delete 会抛 IntegrityError（界面上就是 500）。
    from backend.models.finding import Finding
    refs = await db.scalar(
        select(func.count()).where(Finding.vuln_knowledge_id == knowledge_id)
    ) or 0
    if refs and not force:
        raise HTTPException(
            409,
            f"这条情报已被 {refs} 条漏洞引用（被动匹配生成）。"
            "先处理那些漏洞，或带 force=true 只解除关联再删除。",
        )
    if refs and force:
        await db.execute(
            Finding.__table__.update()
            .where(Finding.vuln_knowledge_id == knowledge_id)
            .values(vuln_knowledge_id=None)
        )

    await db.delete(item)
    await db.commit()
    return {"status": "deleted", "id": knowledge_id, "unlinked_findings": refs}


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
    sync_vulnerability_intel.delay("nvd")
    return {"status": "triggered", "source": "nvd", "message": "NVD 抓取任务已提交后台执行，请稍后刷新查看"}


@router.post("/fetch-cnvd")
async def trigger_cnvd_fetch(request: Request, db: AsyncSession = Depends(get_db)):
    """CNVD 导入。

    实话：CNVD 没有公开接口，`cnvd_fetcher` 里现在是一份内置样例（1 条），
    靠抓页面在客户环境里随时会挂。所以这里不做「抓取」的承诺，
    同步跑完直接告诉用户导入了什么、以及正式情报该怎么来。
    """
    if request.state.role not in ("admin", "leader"):
        raise HTTPException(403, "仅管理员/组长可触发")

    from backend.intel.cnvd_fetcher import fetch_latest as fetch_cnvd
    before = await db.scalar(select(func.count()).select_from(VulnKnowledge))
    try:
        fetch_cnvd()
    except Exception as e:
        raise HTTPException(502, f"CNVD 导入失败：{e}")
    after = await db.scalar(select(func.count()).select_from(VulnKnowledge))
    added = max(0, (after or 0) - (before or 0))
    return {
        "status": "done",
        "source": "cnvd",
        "added": added,
        "message": (
            f"CNVD 没有公开接口，这次导入的是内置样例（新增 {added} 条）。"
            "正式情报建议手动录入，或接商业威胁情报源。"
        ),
    }
