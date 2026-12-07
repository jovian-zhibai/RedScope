from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.core.rbac import require_project
from backend.models.project import Project
from backend.models.asset import Asset
from backend.models.finding import Finding

router = APIRouter()


class ProjectCreate(BaseModel):
    name: str
    description: str | None = None
    mode: str  # combat / range / research
    client_name: str | None = None
    client_contact: str | None = None
    emergency_contact: str | None = None
    auth_start_date: str | None = None
    auth_end_date: str | None = None
    scan_intensity: str = "standard"
    max_concurrency: int = 50
    sensitive_data_policy: str = "mask"


class ProjectUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    status: str | None = None
    scan_intensity: str | None = None
    max_concurrency: int | None = None


@router.get("")
async def list_projects(status: str | None = None, request: Request = None, db: AsyncSession = Depends(get_db)):
    from sqlalchemy.orm import selectinload

    query = select(
        Project,
        func.count(Asset.id.distinct()).label("asset_count"),
        func.count(Finding.id.distinct()).label("finding_count"),
    ).outerjoin(
        Asset, (Asset.project_id == Project.id) & (Asset.deleted_at == None)
    ).outerjoin(
        Finding, (Finding.project_id == Project.id) & (Finding.deleted_at == None)
    ).where(Project.deleted_at == None).group_by(Project.id).order_by(Project.updated_at.desc())

    if status:
        query = query.where(Project.status == status)

    if request and hasattr(request.state, 'role') and request.state.role != 'admin':
        user_id = getattr(request.state, 'user_id', 0)
        query = query.where(Project.created_by == user_id)

    result = await db.execute(query)
    rows = result.all()

    items = []
    for p, asset_count, finding_count in rows:
        items.append({
            "id": p.id, "name": p.name, "mode": p.mode, "status": p.status,
            "client_name": p.client_name, "description": p.description,
            "asset_count": asset_count, "finding_count": finding_count,
            "auth_end_date": str(p.auth_end_date) if p.auth_end_date else None,
            "created_at": p.created_at.isoformat() if p.created_at else None,
            "updated_at": p.updated_at.isoformat() if p.updated_at else None,
        })
    return {"items": items, "total": len(items)}


@router.post("")
async def create_project(req: ProjectCreate, request: Request, db: AsyncSession = Depends(get_db)):
    from datetime import date

    # 实战模式必须有授权期和客户名。
    #
    # 这不是形式主义：报告里「授权依据 / 授权期间」直接读这两个字段，
    # 空着交付给客户，客户拿着报告也没法证明「这次测试是被允许的」。
    # 扫描本身更要紧 —— 没有授权期就去打客户系统，出事时说不清。
    # 靶场 / 研究模式不强制（自己搭的环境、公开靶场，不需要授权书）。
    if req.mode == "combat":
        missing = []
        if not (req.client_name or "").strip():
            missing.append("客户名称")
        if not req.auth_start_date:
            missing.append("授权开始日期")
        if not req.auth_end_date:
            missing.append("授权截止日期")
        if missing:
            raise HTTPException(
                400,
                f"实战模式必须填写：{'、'.join(missing)}。"
                "这三个字段会写进报告的授权依据，也是出事时的凭证。"
                "如果是自建靶场或研究，请把项目模式改成「靶场」或「研究」。",
            )
        if req.auth_start_date and req.auth_end_date \
                and req.auth_end_date < req.auth_start_date:
            raise HTTPException(400, "授权截止日期不能早于开始日期")

    project = Project(
        name=req.name,
        description=req.description,
        mode=req.mode,
        client_name=req.client_name,
        client_contact=req.client_contact,
        emergency_contact=req.emergency_contact,
        scan_intensity=req.scan_intensity,
        max_concurrency=req.max_concurrency,
        sensitive_data_policy=req.sensitive_data_policy,
        created_by=request.state.user_id,
    )
    if req.auth_start_date:
        project.auth_start_date = date.fromisoformat(req.auth_start_date)
    if req.auth_end_date:
        project.auth_end_date = date.fromisoformat(req.auth_end_date)

    db.add(project)
    await db.flush()
    pid, pname, pmode = project.id, project.name, project.mode
    await db.commit()   # 同上：建完立刻查列表/写子资源时必须已可见
    return {"id": pid, "name": pname, "mode": pmode}


@router.get("/{project_id}")
async def get_project(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    project = await db.get(Project, project_id)
    # 软删除的项目对接口层就等于不存在，否则删了还能读到
    if not project or project.deleted_at is not None:
        raise HTTPException(404, "项目不存在")

    asset_count = await db.scalar(select(func.count()).where(Asset.project_id == project_id, Asset.deleted_at == None))
    finding_count = await db.scalar(select(func.count()).where(Finding.project_id == project_id, Finding.deleted_at == None))

    return {
        "id": project.id, "name": project.name, "mode": project.mode,
        "status": project.status, "description": project.description,
        "client_name": project.client_name, "client_contact": project.client_contact,
        "emergency_contact": project.emergency_contact,
        "scan_intensity": project.scan_intensity, "max_concurrency": project.max_concurrency,
        "sensitive_data_policy": project.sensitive_data_policy,
        "auth_start_date": str(project.auth_start_date) if project.auth_start_date else None,
        "auth_end_date": str(project.auth_end_date) if project.auth_end_date else None,
        "asset_count": asset_count, "finding_count": finding_count,
        "created_at": project.created_at.isoformat() if project.created_at else None,
    }


@router.put("/{project_id}")
async def update_project(project_id: int, req: ProjectUpdate, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    project = await db.get(Project, project_id)
    # 软删除的项目视为不存在
    if not project or project.deleted_at is not None:
        raise HTTPException(404, "项目不存在")

    for field, value in req.model_dump(exclude_unset=True).items():
        setattr(project, field, value)
    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"id": project.id, "status": "updated"}


@router.post("/{project_id}/emergency-stop")
async def emergency_stop(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    from backend.core.engine_orchestrator import orchestrator
    from backend.models.scan_task import ScanTask
    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(404, "项目不存在")

    result = await db.execute(
        select(ScanTask).where(ScanTask.project_id == project_id, ScanTask.status == "running")
    )
    running_tasks = result.scalars().all()
    for task in running_tasks:
        for key in list(orchestrator._running_jobs.keys()):
            if key.startswith(f"{task.id}_"):
                await orchestrator.stop_engine(key)
        task.status = "stopped"
        task.stopped_reason = "项目紧急停止"

    project.status = "paused"
    await db.flush()
    await db.commit()  # 显式提交：避免客户端紧接着的请求读到未提交数据
    return {"status": "stopped", "message": f"已停止 {len(running_tasks)} 个扫描任务"}


@router.delete("/{project_id}")
async def delete_project(
    project_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """软删除项目。

    模型本来就有 deleted_at，但一直没有删除接口：项目只建不删，列表越积
    越长。这里做软删，资产/漏洞/报告全部保留，随时可恢复。
    """
    if request and request.state.role not in ("admin", "leader"):
        raise HTTPException(403, "只有管理员或组长可以删除项目")

    project = await db.get(Project, project_id)
    if not project or project.deleted_at is not None:
        raise HTTPException(404, "项目不存在")

    from datetime import datetime as _dt

    project.deleted_at = _dt.now()
    await db.commit()
    return {"status": "deleted", "project_id": project_id, "soft": True}
