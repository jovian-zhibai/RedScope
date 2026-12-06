"""报告模板管理。

为什么需要这一层：同一家公司给客户出的报告应该长得一致。之前每次生成都要
重新选一遍 report_type 和章节，样式写死在代码里，换个人出报告格式就变了。

这里的模板是「可复用的报告配方」：哪些章节、按什么顺序、封面写什么、
主色调是什么。生成报告时传 template_id 即可。
"""

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.auth import get_current_user
from backend.database import get_db
from backend.models.operational import (
    BUILTIN_TEMPLATES,
    SECTION_CATALOG,
    ReportTemplate,
)

router = APIRouter()


class TemplateIn(BaseModel):
    name: str
    description: str = ""
    report_type: str = "pentest"
    sections: list[dict] = []
    cover_config: dict = {}
    style_config: dict = {}


def _serialize(t: ReportTemplate) -> dict:
    return {
        "id": t.id,
        "name": t.name,
        "description": t.description or "",
        "report_type": t.report_type or "pentest",
        "sections": t.sections or [],
        "cover_config": t.cover_config or {},
        "style_config": t.style_config or {},
        "is_builtin": bool(t.is_builtin),
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


async def ensure_builtin_templates(db: AsyncSession) -> None:
    """把内置模板种进去，并且给已有模板补齐新增的章节（幂等）。

    为什么不能只在空表时种：升级会新增章节（比如「测试方法与覆盖范围」），
    老部署里模板已经存在，直接 return 就永远拿不到新章节 ——
    客户用模板出报告时这一章会凭空消失，而且没有任何报错。
    """
    existing = (await db.execute(
        select(ReportTemplate).where(ReportTemplate.is_builtin == True)  # noqa: E712
    )).scalars().all()

    if existing:
        by_name = {t.name: t for t in existing}
        patched = False
        for spec in BUILTIN_TEMPLATES:
            tpl = by_name.get(spec["name"])
            if not tpl:
                continue
            cur = tpl.sections if isinstance(tpl.sections, list) else []
            have = {s.get("key") for s in cur if isinstance(s, dict)}
            added = [dict(s, enabled=True) for s in spec["sections"]
                     if s.get("key") not in have]
            if added:
                # 按目录顺序插入，别一股脑塞到末尾
                order = {s["key"]: i for i, s in enumerate(SECTION_CATALOG)}
                merged = cur + added
                merged.sort(key=lambda s: order.get(s.get("key"), 999))
                tpl.sections = merged
                patched = True
        if patched:
            await db.commit()
        return

    for spec in BUILTIN_TEMPLATES:
        db.add(ReportTemplate(
            name=spec["name"],
            description=spec["description"],
            report_type=spec["report_type"],
            sections=spec["sections"],
            cover_config={"company": "", "confidential_text": "机密文件 - 仅限授权人员查阅"},
            style_config={"font": "微软雅黑", "font_size": 10, "primary_color": "F85149"},
            is_builtin=True,
        ))
    await db.commit()


@router.post("/upload-logo")
async def upload_logo(file: UploadFile = File(...), _=Depends(get_current_user)):
    """上传报告封面用的 logo。

    限制：只认 png/jpg，200KB 以内。logo 会原样嵌进每个客户报告，
    不做校验等于让任意文件进入交付物。
    """
    import uuid
    from pathlib import Path as _P
    from backend.config import get_settings

    ext = (file.filename or "").rsplit(".", 1)[-1].lower()
    if ext not in ("png", "jpg", "jpeg"):
        raise HTTPException(400, "只支持 png / jpg")

    data = await file.read()
    if len(data) > 200 * 1024:
        raise HTTPException(400, "logo 不能超过 200KB")

    # 魔数校验：扩展名可以伪造，文件头不会
    if not (data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff"):
        raise HTTPException(400, "文件内容不是有效的图片")

    out_dir = _P(get_settings().scan_output_dir) / "logos"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"{uuid.uuid4().hex[:12]}.{ext}"
    out = out_dir / name
    out.write_bytes(data)
    return {"logo_path": str(out), "filename": name, "size": len(data)}


@router.get("/catalog")
async def get_catalog(_=Depends(get_current_user)):
    """可用章节清单。前端用它渲染「章节开关 + 拖拽排序」。"""
    return {"items": SECTION_CATALOG}


@router.get("")
async def list_templates(_=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    await ensure_builtin_templates(db)
    rows = await db.execute(select(ReportTemplate).order_by(ReportTemplate.is_builtin.desc(), ReportTemplate.id))
    return {"items": [_serialize(t) for t in rows.scalars().all()]}


@router.post("")
async def create_template(req: TemplateIn, user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    if not req.name.strip():
        raise HTTPException(400, "模板名称不能为空")

    # 章节 key 必须在目录里，避免存进去一个渲染不出来的配置
    valid = {c["key"] for c in SECTION_CATALOG}
    sections = [s for s in req.sections if isinstance(s, dict) and s.get("key") in valid]

    tpl = ReportTemplate(
        name=req.name.strip(),
        description=req.description,
        report_type=req.report_type,
        sections=sections,
        cover_config=req.cover_config,
        style_config=req.style_config,
        is_builtin=False,
        created_by=getattr(user, "id", None),
    )
    db.add(tpl)
    await db.flush()
    await db.commit()   # 显式提交：否则客户端紧接着套用会 404
    return _serialize(tpl)


@router.get("/{template_id}")
async def get_template(template_id: int, _=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    tpl = await db.get(ReportTemplate, template_id)
    if not tpl:
        raise HTTPException(404, "模板不存在")
    return _serialize(tpl)


@router.put("/{template_id}")
async def update_template(template_id: int, req: TemplateIn, _=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    tpl = await db.get(ReportTemplate, template_id)
    if not tpl:
        raise HTTPException(404, "模板不存在")
    if tpl.is_builtin:
        raise HTTPException(403, "内置模板不可修改，请复制一份再改")

    valid = {c["key"] for c in SECTION_CATALOG}
    tpl.name = req.name.strip() or tpl.name
    tpl.description = req.description
    tpl.report_type = req.report_type
    tpl.sections = [s for s in req.sections if isinstance(s, dict) and s.get("key") in valid]
    tpl.cover_config = req.cover_config
    tpl.style_config = req.style_config
    await db.flush()
    await db.commit()
    return _serialize(tpl)


@router.post("/{template_id}/duplicate")
async def duplicate_template(template_id: int, _=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """复制模板。内置模板不可改，想定制就复制一份。"""
    src = await db.get(ReportTemplate, template_id)
    if not src:
        raise HTTPException(404, "模板不存在")
    tpl = ReportTemplate(
        name=f"{src.name} 副本",
        description=src.description,
        report_type=src.report_type,
        sections=src.sections,
        cover_config=src.cover_config,
        style_config=src.style_config,
        is_builtin=False,
    )
    db.add(tpl)
    await db.flush()
    await db.commit()
    return _serialize(tpl)


@router.delete("/{template_id}")
async def delete_template(template_id: int, _=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    tpl = await db.get(ReportTemplate, template_id)
    if not tpl:
        raise HTTPException(404, "模板不存在")
    if tpl.is_builtin:
        raise HTTPException(403, "内置模板不可删除")
    await db.delete(tpl)
    await db.commit()
    return {"message": "已删除"}