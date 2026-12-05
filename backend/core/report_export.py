"""报告导出：docx → html / pdf / xlsx。

此前 download 端点根本没有 format 参数，三种格式返回的都是同一个 docx 文件，
连 media_type 都固定写成 docx —— 用户以为导出了 PDF，实际拿到的还是 Word。

这里按目标格式真做转换：
  html  用 python-docx 遍历段落与表格手写（结构简单，够用）
  pdf   html 再经 weasyprint 渲染（容器内已装 cairo/pango + Noto CJK 字体）
  xlsx  直接查库生成漏洞清单，比从 docx 反解析可靠得多
"""
from __future__ import annotations

import html as html_mod
from pathlib import Path


# ---------------------------------------------------------------- docx -> html

def docx_to_html(docx_path: str | Path, title: str = "报告") -> str:
    from docx import Document
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    doc = Document(str(docx_path))
    parts: list[str] = []

    def esc(s: str) -> str:
        return html_mod.escape(s or "")

    # 按文档顺序遍历（docx 的 body 里段落和表格是同级元素）
    body = doc.element.body
    for child in body.iterchildren():
        tag = child.tag.split("}")[-1]
        if tag == "p":
            para = Paragraph(child, doc)
            text = para.text.strip()
            if not text:
                parts.append("<p>&nbsp;</p>")
                continue
            style = (para.style.name or "").lower()
            if style.startswith("heading 1") or style == "title":
                parts.append(f"<h1>{esc(text)}</h1>")
            elif style.startswith("heading 2"):
                parts.append(f"<h2>{esc(text)}</h2>")
            elif style.startswith("heading 3"):
                parts.append(f"<h3>{esc(text)}</h3>")
            elif "list" in style:
                parts.append(f"<li>{esc(text)}</li>")
            else:
                # 代码块：等宽字体段落
                is_mono = any(
                    (r.font.name or "").lower() in ("consolas", "courier new", "monospace")
                    for r in para.runs
                )
                parts.append(f"<pre>{esc(text)}</pre>" if is_mono else f"<p>{esc(text)}</p>")
        elif tag == "tbl":
            tbl = Table(child, doc)
            parts.append('<table border="1" cellspacing="0" cellpadding="6">')
            for row in tbl.rows:
                parts.append("<tr>" + "".join(f"<td>{esc(c.text)}</td>" for c in row.cells) + "</tr>")
            parts.append("</table>")

    style = """
    <style>
      body { font-family: "Noto Sans CJK SC", "Noto Sans SC", sans-serif;
             font-size: 11pt; line-height: 1.7; color: #222; margin: 36px; }
      h1 { font-size: 20pt; border-bottom: 2px solid #2c3e50; padding-bottom: 6px; }
      h2 { font-size: 15pt; margin-top: 22px; color: #2c3e50; }
      h3 { font-size: 12.5pt; }
      pre { background: #f5f5f5; border-left: 3px solid #999; padding: 8px;
            font-family: "DejaVu Sans Mono", monospace; font-size: 9pt;
            white-space: pre-wrap; word-break: break-all; }
      table { border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 10pt; }
      td { border: 1px solid #bbb; padding: 5px 8px; }
    </style>
    """
    return f"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><title>{esc(title)}</title>{style}</head><body>{''.join(parts)}</body></html>"


# ---------------------------------------------------------------- html -> pdf

def html_to_pdf(html_text: str, out_path: str | Path) -> Path:
    import weasyprint

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    weasyprint.HTML(string=html_text).write_pdf(str(out))
    return out


# ---------------------------------------------------------------- xlsx

def build_findings_xlsx(findings, project_title: str, out_path: str | Path) -> Path:
    """漏洞清单 Excel：甲方最常要的东西，表格比 Word 更合适。

    findings 由调用方查好后传入（异步上下文里不能直接跑同步查询）。
    """
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    rows = list(findings)
    wb = Workbook()
    ws = wb.active
    ws.title = "漏洞清单"
    headers = ["编号", "漏洞名称", "类型", "风险等级", "CVSS", "目标", "描述", "修复建议", "状态"]
    ws.append(headers)

    fill = PatternFill("solid", fgColor="2C3E50")
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = fill
        cell.alignment = Alignment(horizontal="center", vertical="center")

    severity_cn = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
    for i, f in enumerate(rows, 1):
        # f 可以是 Finding 对象，也可以是调用方组装好的 dict（带 target）
        get = (lambda k, d="": f.get(k, d)) if isinstance(f, dict) else (lambda k, d="": getattr(f, k, d) or d)
        ws.append([
            i,
            get("title"),
            get("vuln_type"),
            severity_cn.get(str(get("severity")).lower(), get("severity")),
            float(get("cvss_score")) if get("cvss_score") else "",
            str(get("target"))[:120],
            str(get("description"))[:500],
            str(get("solution"))[:500],
            get("fix_status") or get("status"),
        ])

    widths = [6, 34, 16, 10, 8, 40, 50, 50, 10]
    for idx, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=idx).column_letter].width = w
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    wb.save(str(out))
    return out


# ---------------------------------------------------------------- 统一入口

MEDIA_TYPES = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}


def export_report(report, target_format: str, findings=None) -> tuple[Path, str]:
    """把报告导出成指定格式，返回 (文件路径, media_type)。

    同格式直接返回原文件；不同格式实时转换并缓存到同目录。
    """
    target_format = (target_format or report.format or "docx").lower()
    if target_format not in MEDIA_TYPES:
        target_format = "docx"

    src = Path(report.file_path) if report.file_path else None
    if src is None or not src.exists():
        raise FileNotFoundError("报告文件未生成")

    current = (report.format or "docx").lower()
    if target_format == current:
        return src, MEDIA_TYPES[target_format]

    cached = src.with_suffix("." + target_format)
    if cached.exists() and cached.stat().st_size > 0:
        return cached, MEDIA_TYPES[target_format]

    title = report.title or "报告"

    if target_format == "xlsx":
        build_findings_xlsx(findings or [], title, cached)
    else:
        html_text = docx_to_html(src, title) if current == "docx" else src.read_text(encoding="utf-8", errors="ignore")
        if target_format == "html":
            cached.write_text(html_text, encoding="utf-8")
        elif target_format == "pdf":
            html_to_pdf(html_text, cached)
        else:
            raise ValueError(f"不支持的格式: {target_format}")

    return cached, MEDIA_TYPES[target_format]
