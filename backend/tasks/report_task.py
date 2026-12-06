"""Report generation Celery task."""

from datetime import datetime
from backend.tasks.celery_app import celery_app
from backend.database_sync import SyncSession
from backend.core.report_generator import ReportGenerator
from backend.models.operational import Report, ReportTemplate


@celery_app.task(name="generate_report")
def generate_report_task(report_id: int, project_id: int, template_id: int | None = None):
    with SyncSession() as db:
        # 带模板生成：章节顺序、封面、样式都按模板走；没传则保持原默认
        template = db.get(ReportTemplate, template_id) if template_id else None
        generator = ReportGenerator(db, project_id, template=template)
        output_path = generator.generate_docx()

        report = db.get(Report, report_id)
        if report:
            report.file_path = output_path
            report.generated_at = datetime.now()
        db.commit()

    return {"report_id": report_id, "file_path": output_path}
