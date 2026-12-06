from datetime import datetime
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.core.rbac import require_project
from backend.models.operational import Report

router = APIRouter()


class ReportGenerateRequest(BaseModel):
    title: str = "渗透测试报告"
    report_type: str = "pentest"
    include_sections: list[str] = ["summary", "findings", "statistics"]
    compliance_std: str | None = None
    format: str = "docx"
    # 报告模板：决定章节顺序与封面。为空时按默认章节全出（向后兼容）
    template_id: int | None = None


@router.get("")
async def list_reports(project_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Report).where(Report.project_id == project_id).order_by(Report.created_at.desc())
    )
    reports = result.scalars().all()
    return {"items": [
        {
            "id": r.id, "title": r.title, "report_type": r.report_type,
            "format": r.format, "compliance_std": r.compliance_std,
            "file_path": r.file_path,
            "has_file": bool(r.file_path and Path(r.file_path).exists()),
            "generated_at": r.generated_at.isoformat() if r.generated_at else None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in reports
    ]}


@router.get("/{report_id}/download")
async def download_report(
    project_id: int,
    report_id: int,
    format: str | None = None,
    token: str = None,
    _=Depends(require_project),
    db: AsyncSession = Depends(get_db),
):
    """下载报告。format 可选 docx/html/pdf/xlsx，不同格式实时转换。

    此前这个端点没有 format 参数，三种格式返回的都是同一个 docx 文件，
    media_type 也写死成 docx —— 导出的 PDF 打不开 Word 之外的东西。
    """
    report = await db.get(Report, report_id)
    if not report or report.project_id != project_id:
        raise HTTPException(404, "报告不存在")
    if not report.file_path or not Path(report.file_path).exists():
        raise HTTPException(404, "报告文件未生成或已被清理")

    from backend.core.report_export import export_report

    target = (format or report.format or "docx").lower()

    findings = None
    if target == "xlsx":
        from sqlalchemy import select

        from backend.models.asset import Asset
        from backend.models.finding import Finding

        rows = (
            await db.execute(
                select(Finding, Asset)
                .outerjoin(Asset, Finding.asset_id == Asset.id)
                .where(Finding.project_id == project_id)
                .order_by(Finding.severity, Finding.id)
            )
        ).all()
        findings = [
            {
                "title": f.title,
                "vuln_type": f.vuln_type,
                "severity": f.severity,
                "cvss_score": f.cvss_score,
                "target": (f"{a.host}:{a.port}" if a else "") or "",
                "description": f.description,
                "solution": f.solution,
                "fix_status": f.fix_status,
            }
            for f, a in rows
        ]

    try:
        path, media_type = export_report(report, target, findings)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    except Exception as e:
        raise HTTPException(500, f"导出 {target} 失败: {e}")

    return FileResponse(
        str(path),
        filename=f"{report.title}.{path.suffix.lstrip('.')}",
        media_type=media_type,
    )


@router.get("/{report_id}/preview")
async def preview_report(project_id: int, report_id: int, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    """Return report content as structured JSON for in-browser preview."""
    report = await db.get(Report, report_id)
    if not report or report.project_id != project_id:
        raise HTTPException(404, "报告不存在")

    from backend.models.project import Project
    from backend.models.finding import Finding
    from backend.models.asset import Asset
    from sqlalchemy import select

    project = await db.get(Project, project_id)
    findings_result = await db.execute(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.is_false_positive == False,
            Finding.deleted_at == None,
        ).order_by(Finding.severity)
    )
    findings = findings_result.scalars().all()
    assets_result = await db.execute(
        select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None)
    )
    assets = assets_result.scalars().all()

    sev_counts = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    return {
        "title": report.title,
        "project_name": project.name if project else "",
        "client_name": project.client_name if project else "",
        "generated_at": report.generated_at.isoformat() if report.generated_at else None,
        "summary": {
            "total": len(findings),
            "critical": sev_counts.get("critical", 0),
            "high": sev_counts.get("high", 0),
            "medium": sev_counts.get("medium", 0),
            "low": sev_counts.get("low", 0),
            "info": sev_counts.get("info", 0),
            "asset_count": len(assets),
        },
        "findings": [
            {
                "title": f.title, "severity": f.severity, "vuln_type": f.vuln_type,
                "cvss_score": float(f.cvss_score) if f.cvss_score else None,
                "description": f.description, "detail": f.detail, "solution": f.solution,
            }
            for f in findings
        ],
        "assets": [
            {"host": a.host, "port": a.port, "application": a.application or "", "importance": a.importance}
            for a in assets[:50]
        ],
    }


@router.post("/generate")
async def generate_report(project_id: int, req: ReportGenerateRequest, _=Depends(require_project), db: AsyncSession = Depends(get_db)):
    report = Report(
        project_id=project_id,
        title=req.title,
        report_type=req.report_type,
        template_id=req.template_id,
        include_sections=req.include_sections,
        compliance_std=req.compliance_std,
        format=req.format,
    )
    db.add(report)
    await db.flush()
    rid = report.id
    # 必须先提交再投递任务：worker 拿到 id 后立刻查库，未提交就查不到（QueryError）
    await db.commit()

    from backend.tasks.report_task import generate_report_task
    # 传模板 id：报告按模板的章节顺序和封面生成
    generate_report_task.delay(rid, project_id, report.template_id)

    return {"id": rid, "status": "generating", "message": "报告生成任务已提交"}
