"""Import/export: handles data import from external tools and export for clients."""

import csv
import json
import io
from pathlib import Path
from sqlalchemy import select
from sqlalchemy.orm import Session
from backend.models.asset import Asset
from backend.models.finding import Finding


def import_assets_from_csv(db: Session, project_id: int, csv_content: str) -> int:
    reader = csv.DictReader(io.StringIO(csv_content))
    count = 0
    for row in reader:
        host = row.get("host") or row.get("ip") or row.get("域名") or row.get("IP")
        if not host:
            continue
        port = row.get("port") or row.get("端口")
        asset = Asset(
            project_id=project_id,
            asset_type="ip" if _is_ip(host) else "domain",
            host=host.strip(),
            port=int(port) if port and port.isdigit() else None,
            application=row.get("application") or row.get("应用") or row.get("系统"),
            importance=row.get("importance") or row.get("重要性") or "normal",
            discovered_by="csv_import",
        )
        db.add(asset)
        count += 1
    db.commit()
    return count


def import_nessus_xml(db: Session, project_id: int, xml_content: str) -> int:
    import defusedxml.ElementTree as ET
    root = ET.fromstring(xml_content)
    count = 0

    for report_host in root.findall(".//ReportHost"):
        host_name = report_host.get("name", "")
        for item in report_host.findall("ReportItem"):
            plugin_name = item.get("pluginName", "")
            severity_num = int(item.get("severity", "0"))
            severity_map = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
            severity = severity_map.get(severity_num, "info")
            port = item.get("port", "0")
            desc = item.findtext("description", "")
            solution = item.findtext("solution", "")
            cve_el = item.find("cve")
            cve_id = cve_el.text if cve_el is not None else None

            if severity_num < 1:
                continue

            finding = Finding(
                project_id=project_id,
                title=f"{plugin_name} - {host_name}:{port}"[:500],
                vuln_type="nessus_finding",
                severity=severity,
                description=desc[:4000],
                solution=solution[:4000],
                found_by="nessus_import",
            )
            db.add(finding)
            count += 1

    db.commit()
    return count


def export_findings_csv(db: Session, project_id: int) -> str:
    findings = db.execute(
        select(Finding).where(Finding.project_id == project_id, Finding.deleted_at == None).order_by(Finding.severity)
    ).scalars().all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["编号", "漏洞名称", "类型", "严重程度", "CVSS", "修复状态", "描述", "修复建议", "发现方式", "发现时间"])

    for i, f in enumerate(findings, 1):
        writer.writerow([
            i, f.title, f.vuln_type, f.severity,
            float(f.cvss_score) if f.cvss_score else "",
            f.fix_status, (f.description or "")[:500],
            (f.solution or "")[:500], f.found_by,
            f.created_at.strftime("%Y-%m-%d %H:%M") if f.created_at else "",
        ])

    return output.getvalue()


def export_project_archive(db: Session, project_id: int) -> dict:
    from backend.models.project import Project
    project = db.get(Project, project_id)
    assets = db.execute(select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None)).scalars().all()
    findings = db.execute(select(Finding).where(Finding.project_id == project_id, Finding.deleted_at == None)).scalars().all()

    return {
        "project": {"id": project.id, "name": project.name, "mode": project.mode, "client_name": project.client_name},
        "assets": [{"host": a.host, "port": a.port, "application": a.application, "importance": a.importance} for a in assets],
        "findings": [{"title": f.title, "severity": f.severity, "vuln_type": f.vuln_type, "fix_status": f.fix_status} for f in findings],
        "exported_at": __import__("datetime").datetime.now().isoformat(),
    }


def _is_ip(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


def import_project_archive(db: Session, project_id: int, data: dict) -> dict:
    """把归档快照里的资产与漏洞导入到指定项目。

    只有导出没有导入，等于备份了恢复不回来 —— 迁项目、并项目、跨环境搬
    数据这些场景全都做不了。这里按归档格式反向写回。
    """
    n_assets = n_findings = 0
    skipped = 0

    for a in data.get("assets") or []:
        if not isinstance(a, dict):
            skipped += 1
            continue
        host = str(a.get("host") or "").strip()
        if not host:
            skipped += 1
            continue
        port = a.get("port")
        db.add(Asset(
            project_id=project_id,
            asset_type="ip" if _is_ip(host) else "domain",
            host=host,
            port=int(port) if str(port or "").isdigit() else None,
            application=a.get("application"),
            importance=a.get("importance") or "normal",
            discovered_by="archive_import",
        ))
        n_assets += 1

    for f in data.get("findings") or []:
        if not isinstance(f, dict):
            skipped += 1
            continue
        title = str(f.get("title") or "").strip()
        if not title:
            skipped += 1
            continue
        db.add(Finding(
            project_id=project_id,
            title=title[:500],
            severity=f.get("severity") or "info",
            vuln_type=f.get("vuln_type"),
            description=f.get("description"),
            solution=f.get("solution"),
            fix_status=f.get("fix_status") or "unfixed",
        ))
        n_findings += 1

    db.commit()
    return {"assets": n_assets, "findings": n_findings, "skipped": skipped}
