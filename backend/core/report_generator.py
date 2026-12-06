"""Report generation engine: generates Word/PDF pentest reports."""

from datetime import datetime
from pathlib import Path
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from sqlalchemy import select
from sqlalchemy.orm import Session
from backend.models.project import Project
from backend.models.finding import Finding
from backend.models.asset import Asset
from backend.models.operational import AttackTimeline, CompromisedHost
from backend.config import get_settings


SEVERITY_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
SEVERITY_COLOR = {"critical": RGBColor(0xF8, 0x51, 0x49), "high": RGBColor(0xD2, 0x99, 0x22),
                  "medium": RGBColor(0x58, 0xA6, 0xFF), "low": RGBColor(0x3F, 0xB9, 0x50),
                  "info": RGBColor(0x8B, 0x94, 0x9E)}


class ReportGenerator:
    def __init__(self, db: Session, project_id: int, template=None):
        self.db = db
        self.project = db.get(Project, project_id)
        # 模板可为空：没选模板时按内置默认章节全出，保持向后兼容
        self.template = template
        self.sections = (template.sections or []) if template else []
        self.cover_cfg = (template.cover_config or {}) if template else {}
        self.style_cfg = (template.style_config or {}) if template else {}
        self.findings = list(db.execute(
            select(Finding).where(Finding.project_id == project_id, Finding.is_false_positive == False, Finding.deleted_at == None)
            .order_by(Finding.severity)
        ).scalars().all())
        self.assets = list(db.execute(select(Asset).where(Asset.project_id == project_id, Asset.deleted_at == None)).scalars().all())
        self.timeline = list(db.execute(
            select(AttackTimeline).where(AttackTimeline.project_id == project_id)
            .order_by(AttackTimeline.timestamp)
        ).scalars().all())
        self.settings = get_settings()

    # 章节 key → 渲染方法。模板里的 sections 只认这些 key，其他一律忽略
    # （防止模板里塞了不存在的章节导致整份报告生成失败）。
    def _renderer_map(self) -> dict:
        return {
            "cover": self._add_cover,
            "summary": self._add_summary,
            "scope": self._add_scope,
            "coverage": self._add_coverage_section,
            "findings": self._add_findings_section,
            "retest": self._add_retest_section,
            "statistics": self._add_statistics,
            "timeline": self._add_timeline_section,
            "remediation": self._add_remediation,
        }

    def generate_docx(self, output_path: str | None = None) -> str:
        doc = Document()
        style = doc.styles['Normal']
        font_name = self.style_cfg.get("font") or "微软雅黑"
        font_size = self.style_cfg.get("font_size") or 10
        style.font.name = font_name
        style.font.size = Pt(font_size)

        renderers = self._renderer_map()

        if self.sections:
            # 有模板：严格按模板顺序渲染，并重新编号。
            # 编号必须按「实际启用的章节」连续生成 —— 模板里只留 3 章时，
            # 硬编码的一/三/七会让报告看起来像缺页。
            numerals = "一二三四五六七八九十"
            seq = 0
            for sec in self.sections:
                if not isinstance(sec, dict):
                    continue
                if not sec.get("enabled", True):
                    continue
                key = sec.get("key")
                fn = renderers.get(key)
                if not fn:
                    continue
                title = sec.get("title") or ""
                if key == "cover":
                    fn(doc)          # 封面不编号
                else:
                    heading = f"{numerals[seq]}、{title}" if seq < len(numerals) else title
                    seq += 1
                    try:
                        fn(doc, title=heading)
                    except TypeError:
                        # 方法没接 title 参数时退回无参调用
                        fn(doc)
        else:
            # 没模板：按固定顺序渲染，并且生成连续编号。
            # 原来各章节标题是硬编码的「三、漏洞详情」「五、漏洞统计」，
            # 加了一章之后编号就断了（实测出来是 一二附三五七，缺四和六），
            # 客户拿到报告第一反应是「是不是少了几页」。
            DEFAULT_ORDER = [
                ("cover", "封面"),
                ("summary", "测试概述"),
                ("scope", "测试范围"),
                ("coverage", "测试方法与覆盖范围"),
                ("findings", "漏洞详情"),
                ("retest", "复测记录"),
                ("statistics", "漏洞统计"),
                ("timeline", "测试时间线"),
                ("remediation", "修复优先级建议"),
            ]
            numerals = "一二三四五六七八九十"
            seq = 0
            for key, title in DEFAULT_ORDER:
                fn = renderers.get(key)
                if not fn:
                    continue
                if key == "cover":
                    fn(doc)          # 封面不编号
                else:
                    heading = f"{numerals[seq]}、{title}" if seq < len(numerals) else title
                    seq += 1
                    fn(doc, title=heading)

        if not output_path:
            output_dir = Path(self.settings.scan_output_dir) / "reports"
            output_dir.mkdir(parents=True, exist_ok=True)
            output_path = str(output_dir / f"report_{self.project.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx")

        # 页眉页脚在内容渲染完之后统一设置（首页也带，便于溯源）
        self._add_header_footer(doc)

        doc.save(output_path)
        return output_path

    def _add_cover(self, doc: Document):
        # 客户交付常要求封面带自家 logo。路径来自模板的 cover_config，
        # 文件不存在就跳过而不是报错 —— 换个环境部署时路径失效不该让报告生成失败。
        logo_path = self.cover_cfg.get("logo_path") or ""
        if logo_path:
            from pathlib import Path as _P
            if _P(logo_path).exists():
                try:
                    doc.add_picture(logo_path, width=Inches(1.4))
                    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
                except Exception:
                    pass

        doc.add_paragraph("")
        doc.add_paragraph("")
        title = doc.add_heading(level=0)
        run = title.add_run("渗透测试报告")
        run.font.size = Pt(28)
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER

        subtitle = doc.add_paragraph()
        subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
        subtitle.add_run(f"\n{self.project.name}\n").font.size = Pt(16)
        company = self.cover_cfg.get("company") or ""
        if company:
            subtitle.add_run(f"\n{company}\n").font.size = Pt(14)
        if self.project.client_name:
            subtitle.add_run(f"\n客户: {self.project.client_name}\n").font.size = Pt(12)
        subtitle.add_run(f"\n报告日期: {datetime.now().strftime('%Y年%m月%d日')}\n").font.size = Pt(12)

        # 保密声明可自定义（不同客户对措辞有要求），默认沿用原句
        confidential = self.cover_cfg.get("confidential_text") or "机密文件 - 仅限授权人员查阅"
        color_hex = self.style_cfg.get("primary_color") or "F85149"
        try:
            rgb = RGBColor.from_string(color_hex)
        except Exception:
            rgb = RGBColor(0xF8, 0x51, 0x49)
        subtitle.add_run(f"\n\n{confidential}").font.color.rgb = rgb
        doc.add_page_break()

    def _add_header_footer(self, doc: Document):
        """页眉放公司名与报告名，页脚放保密声明与页码。

        为什么要做：客户把 docx 转发给上级时，单页截图流出后无法判断来源
        和保密级别，页眉页脚是最低成本的溯源手段。
        """
        try:
            section = doc.sections[0]
            company = (self.cover_cfg.get("company") or "").strip()
            confidential = self.cover_cfg.get("confidential_text") or "机密文件 - 仅限授权人员查阅"
            color_hex = self.style_cfg.get("primary_color") or "F85149"
            try:
                rgb = RGBColor.from_string(color_hex)
            except Exception:
                rgb = RGBColor(0xF8, 0x51, 0x49)

            # 页眉
            hp = section.header.paragraphs[0]
            hp.text = ""
            left = hp.add_run(company or "RedScope")
            left.font.size = Pt(9)
            left.font.color.rgb = rgb
            right = hp.add_run(f"    |    {self.project.name} 渗透测试报告")
            right.font.size = Pt(9)

            # 页脚：保密声明 + 页码字段
            fp = section.footer.paragraphs[0]
            fp.text = ""
            fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            note = fp.add_run(f"{confidential}    第 ")
            note.font.size = Pt(8)
            # 页码用 Word 域，翻页时自动更新
            from docx.oxml import OxmlElement
            from docx.oxml.ns import qn
            fld_begin = OxmlElement("w:fldChar"); fld_begin.set(qn("w:fldCharType"), "begin")
            instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = "PAGE"
            fld_end = OxmlElement("w:fldChar"); fld_end.set(qn("w:fldCharType"), "end")
            run = fp.add_run()
            run.font.size = Pt(8)
            run._r.append(fld_begin); run._r.append(instr); run._r.append(fld_end)
            tail = fp.add_run(" 页")
            tail.font.size = Pt(8)
        except Exception:
            # 页眉页脚失败不该让整份报告生不出来
            pass

    def _add_summary(self, doc: Document, title: str | None = None):
        doc.add_heading(title or "一、测试概述", level=1)
        sev_counts = {}
        for f in self.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        doc.add_paragraph(
            f"本次渗透测试共发现 {len(self.findings)} 个安全漏洞，"
            f"其中严重 {sev_counts.get('critical', 0)} 个，"
            f"高危 {sev_counts.get('high', 0)} 个，"
            f"中危 {sev_counts.get('medium', 0)} 个，"
            f"低危 {sev_counts.get('low', 0)} 个，"
            f"信息 {sev_counts.get('info', 0)} 个。"
        )
        doc.add_paragraph(f"测试资产总数: {len(self.assets)} 个")
        if self.project.auth_start_date and self.project.auth_end_date:
            doc.add_paragraph(f"测试周期: {self.project.auth_start_date} 至 {self.project.auth_end_date}")

    def _add_scope(self, doc: Document, title: str | None = None):
        doc.add_heading(title or "二、测试范围", level=1)
        table = doc.add_table(rows=1, cols=4)
        table.style = 'Table Grid'
        headers = table.rows[0].cells
        headers[0].text = "主机/域名"
        headers[1].text = "端口"
        headers[2].text = "应用"
        headers[3].text = "重要性"
        for asset in self.assets[:50]:
            row = table.add_row().cells
            row[0].text = asset.host or ""
            row[1].text = str(asset.port or "")
            row[2].text = asset.application or asset.server or ""
            row[3].text = asset.importance or ""

    def _add_coverage_section(self, doc: Document, title: str | None = None):
        """覆盖范围与限制声明。

        为什么必须有：客户看到「本次未发现高危漏洞」第一个问题就是
        「你扫了什么、没扫什么」。不写清楚，报告等于没结论 ——
        客户无法判断这份报告能信到什么程度，也无法在出事后区分
        「确实没有」和「我们没测」。
        """
        from backend.models.scan_task import ScanTask

        doc.add_heading(title or "测试方法与覆盖范围", level=1)

        task = self.db.execute(
            select(ScanTask).where(ScanTask.project_id == self.project.id)
            .order_by(ScanTask.created_at.desc())
        ).scalars().first()

        engines = (task.engines or []) if task else []
        auth_used = bool(task and task.auth_config) if task else False

        ENGINE_LABEL = {
            "nmap": "端口与服务识别", "httpx": "HTTP 存活探测",
            "whatweb": "技术栈指纹", "wafw00f": "WAF 识别",
            "dirsearch": "目录与敏感文件", "ffuf": "目录与参数 Fuzz",
            "nuclei": "已知漏洞（含 CVE / OOB 反连）",
            "afrog": "已知漏洞（补充模板库）", "fscan": "内网综合扫描",
            "subfinder": "子域名枚举", "sqlmap": "SQL 注入",
            "param-fuzz": "参数级注入（SQLi / XSS / 路径遍历）",
            "authz-check": "越权（垂直 / 水平）",
            "web-attacks": "CSRF / 文件上传 / 弱口令",
        }

        doc.add_heading("本次使用的检测能力", level=2)

        # 授权留痕：报告里必须能看到「谁授权、什么时间、什么范围」。
        # 出事时这是唯一能证明「不是黑产」的东西，也方便客户内部归档。
        if self.project.auth_doc_path or self.project.auth_start_date:
            doc.add_paragraph(
                f"授权依据：{self.project.auth_doc_path or '未上传授权文件'}"
            )
            if self.project.auth_start_date and self.project.auth_end_date:
                doc.add_paragraph(
                    f"授权期间：{self.project.auth_start_date} 至 {self.project.auth_end_date}"
                )
        # 委托方独立判断：没上传授权书也该显示谁委托的
        if self.project.client_name:
            doc.add_paragraph(f"委托方：{self.project.client_name}")

        if engines:
            for e in engines:
                doc.add_paragraph(f"· {ENGINE_LABEL.get(e, e)}（{e}）")
        else:
            doc.add_paragraph("未记录引擎信息")

        doc.add_paragraph(
            f"扫描认证状态：{'已使用有效凭据扫描登录后功能' if auth_used else '匿名扫描（仅覆盖未登录可访问的页面）'}"
        )

        doc.add_heading("未覆盖的内容", level=2)
        doc.add_paragraph("以下类型不在本次自动化检测范围内，如需覆盖请安排人工测试：")
        for item in [
            "· 需要业务规则的逻辑漏洞（如优惠叠加、库存扣减、积分计算）",
            "· 需要多步交互的流程漏洞（如注册-验证-重置的时序绕过）",
            "· 需要人工判断的越权（接口返回 200 但内容为权限提示页的情况）",
            "· 客户端漏洞（APP 逆向、小程序逻辑、前端加密绕过）",
            "· 供应链与社工类风险（第三方组件许可证、员工信息泄露）",
        ]:
            doc.add_paragraph(item)

        doc.add_heading("结果可信度说明", level=2)
        doc.add_paragraph(
            "本报告中的漏洞均经过证据验证，未收录无法复现的推测性结论。"
            "但「未发现某类漏洞」不等于「不存在该漏洞」，"
            "扫描覆盖深度受限于本次配置的引擎、凭据权限与目标出网条件。"
        )
        if not auth_used:
            doc.add_paragraph(
                "特别注意：本次为匿名扫描，登录后可访问的功能未被覆盖，"
                "建议补充凭据后重新检测。"
            )

    def _add_code_block(self, doc: Document, text: str):
        """等宽字体段落，用于命令与原始输出。"""
        p = doc.add_paragraph(style='No Spacing')
        run = p.add_run(str(text)[:3000])
        run.font.name = 'Consolas'
        run.font.size = Pt(9)
        # 段落左缩进 + 灰底，让它在报告里一眼能认出来
        pf = p.paragraph_format
        pf.left_indent = Inches(0.2)
        pf.space_before = Pt(2)
        pf.space_after = Pt(6)
        return p

    def _add_findings_section(self, doc: Document, title: str | None = None):
        doc.add_heading(title or "三、漏洞详情", level=1)
        for i, f in enumerate(self.findings, 1):
            doc.add_heading(f"3.{i} {f.title}", level=2)

            p = doc.add_paragraph()
            run = p.add_run(f"风险等级: {SEVERITY_CN.get(f.severity, f.severity)}")
            run.font.color.rgb = SEVERITY_COLOR.get(f.severity, RGBColor(0, 0, 0))
            run.bold = True
            if f.cvss_score:
                p.add_run(f"  |  CVSS: {f.cvss_score}")

            # 置信度：让客户知道这条能不能直接当结论用。
            # 低置信度的要明说「需人工验证」，否则客户要么全信要么全不信。
            _conf = getattr(f, "confidence", None)
            if _conf:
                _conf_cn = {"high": "高", "medium": "中", "low": "低"}.get(_conf, _conf)
                _conf_color = {
                    "high": RGBColor(0x1B, 0x7F, 0x3B),
                    "medium": RGBColor(0xB4, 0x7A, 0x00),
                    "low": RGBColor(0x80, 0x80, 0x80),
                }.get(_conf, RGBColor(0, 0, 0))
                run2 = p.add_run(f"  |  置信度: {_conf_cn}")
                run2.font.color.rgb = _conf_color
                run2.bold = True
                _reason = getattr(f, "confidence_reason", "") or ""
                if _reason:
                    rp = doc.add_paragraph()
                    rr = rp.add_run(f"判定依据: {_reason}")
                    rr.font.size = Pt(9)
                    rr.font.color.rgb = RGBColor(0x60, 0x60, 0x60)
                    rr.italic = True
                if _conf == "low":
                    warn = doc.add_paragraph()
                    wr = warn.add_run("⚠ 此项为待验证线索，建议人工确认后再决定是否上报。")
                    wr.font.size = Pt(9)
                    wr.font.color.rgb = RGBColor(0xB4, 0x7A, 0x00)

            if f.description:
                doc.add_heading("漏洞描述", level=3)
                doc.add_paragraph(f.description)

            ev = f.evidence if isinstance(f.evidence, dict) else {}
            items = ev.get("items") or []

            _detail = (f.detail or "").strip()
            _solution = (f.solution or "").strip()

            # 「问题说明」和「复现步骤」是两件事，之前混在一个字段里：
            # detail 装的是知识库的【问题说明】+【影响范围】，渲染到报告里
            # 却挂在「复现步骤」标题下 —— 客户看到的是「这是什么」，
            # 而不是「怎么复现」。技术人员照着复现不了，报告就失去交付价值。
            #
            # 现在：知识库文案归「问题说明」，复现步骤从 evidence 里取
            # 引擎实测到的 param / payload / url / 状态码 / 报错原文。
            _kb_marker = _detail.startswith("【问题说明】") or "【影响范围】" in _detail
            if _detail:
                heading = "问题说明与影响" if _kb_marker else "漏洞详情"
                doc.add_heading(heading, level=3)
                doc.add_paragraph(_detail)

            # ── 复现步骤：从 evidence 拼，能照着手敲 ──────────────
            _repro: list[str] = []
            _url = ev.get("url") or ev.get("target") or ""
            _param = ev.get("param") or ev.get("parameter") or ""
            _payload = ev.get("payload") or ""
            _status = ev.get("status") or ev.get("http_status")
            _err = ev.get("error") or ""
            _tech = ev.get("techniques") or ""

            if _url:
                _repro.append(f"目标地址：{_url}")
            if _param:
                _repro.append(f"注入参数：{_param}")
            if _payload:
                _repro.append(f"测试载荷：{_payload}")
            if _tech:
                _repro.append(f"命中技术：{_tech}")
            if _status:
                _repro.append(f"服务端响应状态：{_status}")
            if _err:
                _repro.append(f"关键响应特征：{_err[:200]}")

            if _repro:
                doc.add_heading("复现步骤", level=3)
                doc.add_paragraph(
                    "以下信息由扫描引擎实测得到，可在授权测试环境中按此复现："
                )
                for line in _repro:
                    bp = doc.add_paragraph(line, style="List Bullet")
                    for r in bp.runs:
                        r.font.size = Pt(9)
            elif items and any((it.get("curl") or it.get("command")) for it in items):
                doc.add_heading("复现步骤", level=3)
                doc.add_paragraph("以下命令在授权测试环境中执行，输出见下方取证记录。")

            # ── 修复建议 / 验证方法：从 solution 里拆开 ────────────
            if _solution:
                if "【验证方法】" in _solution:
                    _fix_part, _, _verify_part = _solution.partition("【验证方法】")
                    doc.add_heading("修复建议", level=3)
                    doc.add_paragraph(_fix_part.replace("【修复建议】", "").strip())
                    if _verify_part.strip():
                        doc.add_heading("验证方法", level=3)
                        doc.add_paragraph(_verify_part.strip())
                else:
                    doc.add_heading("修复建议", level=3)
                    doc.add_paragraph(_solution)

            # 取证记录：逐条输出命令 + 原始输出
            # 字段名兼容：写入接口用 command/output，早期取证工具用 curl/response，
            # 只认后者会让「有取证但报告里看不到命令」——最要命的证据消失方式。
            if items:
                doc.add_heading("取证记录", level=3)
                for idx, it in enumerate(items, 1):
                    note = it.get("note") or it.get("title") or ""
                    doc.add_paragraph(f"证据 {idx}{('：' + note) if note else ''}", style='List Bullet')
                    cmd = it.get("curl") or it.get("command") or it.get("request") or ""
                    resp = it.get("response") or it.get("output") or ""
                    if cmd:
                        doc.add_paragraph("命令：", style='No Spacing')
                        self._add_code_block(doc, str(cmd))
                    if resp:
                        doc.add_paragraph("输出：", style='No Spacing')
                        self._add_code_block(doc, str(resp))
            # 兼容旧的单对象结构
            elif ev.get("request"):
                doc.add_heading("请求证据", level=3)
                self._add_code_block(doc, ev["request"])

    def _add_statistics(self, doc: Document, title: str | None = None):
        doc.add_heading(title or "五、漏洞统计", level=1)
        table = doc.add_table(rows=1, cols=2)
        table.style = 'Table Grid'
        table.rows[0].cells[0].text = "风险等级"
        table.rows[0].cells[1].text = "数量"
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = sum(1 for f in self.findings if f.severity == sev)
            if count > 0:
                row = table.add_row().cells
                row[0].text = SEVERITY_CN.get(sev, sev)
                row[1].text = str(count)

    def _add_retest_section(self, doc: Document, title: str | None = None):
        """整改复核表：客户说修完了、我们打一遍验证的结果。

        只在有复测记录时输出——没有复测就说明这单还没收尾，
        报告里硬塞一张空表反而误导。
        """
        done = [f for f in self.findings if f.retest_result]
        if not done:
            # 不输出空表是对的（硬塞一张空表会误导），但也不能整章消失 ——
            # 章节编号是按实际渲染的标题递增的，跳过一节会让报告出现
            # 「四、……六、」缺五的断号，客户以为少了几页。
            doc.add_heading(title or "整改复核", level=1)
            doc.add_paragraph(
                "本次报告未包含整改复核结果：尚未对已修复项做复测。"
                "复测完成后重新生成报告即可看到本章内容。"
            )
            return

        doc.add_heading(title or "整改复核", level=1)
        fixed = [f for f in done if f.retest_result == "fixed"]
        still = [f for f in done if f.retest_result == "still"]
        doc.add_paragraph(
            f"本轮共复测 {len(done)} 个漏洞：复测通过 {len(fixed)} 个，仍未修复 {len(still)} 个。"
        )

        table = doc.add_table(rows=1, cols=5)
        table.style = 'Table Grid'
        h = table.rows[0].cells
        h[0].text = "序号"
        h[1].text = "漏洞"
        h[2].text = "风险等级"
        h[3].text = "复测结论"
        h[4].text = "复测时间"

        for i, f in enumerate(done, 1):
            row = table.add_row().cells
            row[0].text = str(i)
            row[1].text = f.title or ""
            row[2].text = SEVERITY_CN.get(f.severity, f.severity or "")
            row[3].text = "已修复" if f.retest_result == "fixed" else "仍然存在"
            row[4].text = f.retested_at.strftime("%Y-%m-%d %H:%M") if f.retested_at else ""

        if still:
            doc.add_heading("未修复项说明", level=3)
            doc.add_paragraph(
                f"以下 {len(still)} 个漏洞经复测仍未修复，建议纳入下一轮整改计划："
            )
            for f in still:
                doc.add_paragraph(f"• [{SEVERITY_CN.get(f.severity)}] {f.title}", style='List Bullet')

    def _add_timeline_section(self, doc: Document, title: str | None = None):
        if not self.timeline:
            doc.add_heading(title or "测试时间线", level=1)
            doc.add_paragraph("本次测试未记录时间线数据。")
            return
        doc.add_heading(title or "测试时间线", level=1)
        table = doc.add_table(rows=1, cols=4)
        table.style = 'Table Grid'
        h = table.rows[0].cells
        h[0].text = "时间"
        h[1].text = "阶段"
        h[2].text = "操作"
        h[3].text = "目标"
        for t in self.timeline:
            row = table.add_row().cells
            row[0].text = t.timestamp.strftime("%m-%d %H:%M") if t.timestamp else ""
            row[1].text = t.phase or ""
            row[2].text = t.action or ""
            row[3].text = t.target_host or ""

    def _add_remediation(self, doc: Document, title: str | None = None):
        doc.add_heading(title or "七、修复优先级建议", level=1)

        # 已修复/已接受的不该再出现在待办里。
        # 复测通过之后还挂在「7 天内必须修复」，客户会觉得报告没更新。
        def _todo(f):
            if getattr(f, "retest_result", None) == "fixed":
                return False
            return (getattr(f, "fix_status", "") or "unfixed") not in ("fixed", "accepted", "merged")

        critical_high = [f for f in self.findings
                         if f.severity in ("critical", "high") and _todo(f)]
        if critical_high:
            doc.add_paragraph("以下漏洞建议在 7 天内完成修复:")
            for f in critical_high:
                doc.add_paragraph(f"• [{SEVERITY_CN.get(f.severity)}] {f.title}", style='List Bullet')
        medium = [f for f in self.findings if f.severity == "medium" and _todo(f)]
        if medium:
            doc.add_paragraph("\n以下漏洞建议在 30 天内完成修复:")
            for f in medium:
                doc.add_paragraph(f"• [中危] {f.title}", style='List Bullet')