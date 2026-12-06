"""置信度评估：判断一条 finding 有多可信。

**为什么需要这个**

扫描器最容易犯的错不是漏报，是误报。客户拿到 50 条漏洞，其中 30 条是
「路径存在」这种没有实际危害的记录，他会失去对工具的信任，然后连真的
那 20 条也不看了。

置信度不改变检测能力，但改变**客户看结果的顺序**：
高置信度的先看，低置信度的自己决定要不要花时间。

**三档判定**

high   —— 有客观证据链，可以当结论用
         · 命中 CVE 且有模板验证（nuclei 完整跑过 matcher）
         · 两个以上引擎独立命中同一目标（交叉验证）
         · 有 response 内容证明危害（如 .git/config 里真读到了 remote url）

medium —— 证据自洽但单一来源
         · 单引擎命中 + 200 状态码 + 敏感路径
         · 单引擎命中但无法拿到完整证据（如只看到状态码）

low    —— 只确认了存在性，没有确认危害
         · 403/401（路径存在但拒绝访问）
         · 301/302 跳转（可能只是配置）
         · 纯目录发现，无敏感内容

**判定依据要写进 reason**，客户问「凭什么说这是真的」时有据可查。
不写理由的话，置信度就是拍脑袋。
"""

from __future__ import annotations


# 这些后缀一旦 200 就是实打实的数据泄露，不只是「路径存在」
_STRONG_LEAK_MARKERS = (
    ".git/config", ".git/HEAD", ".env", ".ds_store", "/.svn/",
    "id_rsa", ".htpasswd", "web.config", "docker-compose.yml",
    "wp-config.php", "config.php.bak", ".sql",
)

# 整个版本库目录可访问：能还原出源码、数据库口令、API Key、内网地址。
# 单个 .git/config 只是信息泄露，整个 .git 可读就是源码全丢 —— 该判 high。
# 用正则精确到路径段，避免误伤 .gitignore / .gitattributes 这类无害文件
# （它们本来就在仓库里，是正常暴露的静态文件）。
import re as _re
_REPO_DIR_RE = _re.compile(r"(^|/)(\.git|\.svn|\.hg)(/|$)", _re.I)

# 这些只说明「有个入口」，不说明有问题
_WEAK_MARKERS = ("robots.txt", "sitemap.xml", "crossdomain.xml", "readme")


def assess(finding: dict, cross_engine_hits: int = 1) -> tuple[str, str]:
    """返回 (confidence, reason)。

    finding: 解析器产出的 dict
    cross_engine_hits: 同一目标上，有多少个引擎独立报了这个问题
                       （目前按 host + 路径 粗粒度统计，1 表示只有本引擎报）
    """
    title = (finding.get("title") or "").lower()
    sev = (finding.get("severity") or "info").lower()
    evidence = finding.get("evidence") or {}
    # URL 来源有好几处：nuclei 放 host，ffuf/sqlmap 放 evidence.url，
    # 有的解析器塞进 title。只看 host 会让 .git、敏感路径这些规则全部落空。
    url = (finding.get("host") or evidence.get("url") or evidence.get("target") or "").lower()

    # ── 最高优先级：CVE 命中 ──────────────────────────────
    # nuclei 的 CVE 模板要么有 matcher 验证响应内容，要么有 interactsh 回连，
    # 都是客观证据。这类不需要再怀疑。
    cve = evidence.get("matched_cve") or finding.get("matched_cve") or ""
    if cve:
        return "high", f"命中 {cve}，模板 matcher 已验证（非猜测）"

    # ── sqlmap 实证注入 ──────────────────────────────────
    # sqlmap 的检出不是「猜测」：报错注入要真的把数据库报错打回来，
    # 时间盲注要真的测出稳定延迟，UNION 要真的拼出列数。
    # 这些是**主动利用成功**的证据，比任何模板匹配都硬，必须给 high。
    # 之前只按「high 级单引擎检出」兜底成 medium，客户会以为需要复核 ——
    # 实际上 sqlmap 已经帮他验证完了。
    if evidence.get("techniques") or (finding.get("found_by") == "sqlmap" and "注入" in title):
        return "high", f"sqlmap 主动验证注入成功（技术：{evidence.get('techniques', '未知')}）"

    # ── 交叉验证 ─────────────────────────────────────────
    # 两个不同引擎同时报同一个问题，误报概率大幅下降。
    # 典型：nuclei 报 .git 泄露，dirsearch 也发现了 .git/ —— 互相印证。
    if cross_engine_hits >= 2:
        return "high", f"{cross_engine_hits} 个引擎独立命中，交叉验证通过"

    # ── nuclei 模板命中 ──────────────────────────────────
    # nuclei 的模板不是「路径存在」这种弱信号：它有 matcher 校验响应内容，
    # 命中就说明服务端确实返回了模板预期的特征。即使没有 CVE 编号，
    # 也该比「只看到状态码」更可信。
    tmpl = evidence.get("template_id") or ""
    if tmpl:
        return "medium", f"nuclei 模板 {tmpl} 命中，响应特征已验证"

    # ── 明确拒绝访问 ─────────────────────────────────────
    if any(code in title for code in ("[401]", "[403]")):
        return "low", "仅确认路径存在（401/403），未取得任何内容"

    # ── 跳转类 ───────────────────────────────────────────
    if "[301]" in title or "[302]" in title:
        # 跳转本身不是漏洞，但如果是跳到登录页/管理页，有价值
        if any(k in title for k in ("admin", "login", "manage", "console")):
            return "medium", "跳转指向管理入口，可能是未授权访问的前置"
        return "low", "301/302 跳转，通常是配置行为而非漏洞"

    # ── 弱信号 ───────────────────────────────────────────
    if any(w in title or w in url for w in _WEAK_MARKERS):
        return "low", "仅发现约定文件（robots/sitemap），无敏感内容"

    # ── 整个版本库目录可访问 ─────────────────────────────
    # skill 里实测过：.git 暴露时 dirsearch 会一条条刷出 .git/config、
    # .git/HEAD、.git/objects/… 几十条，客户看到「40 个高危」，
    # 实际修复动作只有一件事 —— 删掉 .git。这里给 high 并说明危害。
    if _REPO_DIR_RE.search(url) or _REPO_DIR_RE.search(title):
        status = evidence.get("status")
        if status == 200 or "[200]" in title:
            return "high", "版本库目录（.git/.svn）可访问，源码可完整还原"
        return "medium", "版本库目录存在，但未能确认可读取"

    # ── 强泄露标记 + 200 ─────────────────────────────────
    if any(m in title or m in url for m in _STRONG_LEAK_MARKERS):
        # 优先看 evidence 里的真实状态码：ffuf/sqlmap 解析器把 status
        # 放进了 evidence，标题里只有文件名，不看 evidence 就会误判成
        # 「状态码不足以确认」（实测 .git 的 200 被漏判成 low）。
        status = evidence.get("status")
        if status == 200 or "[200]" in title:
            # 有两百状态码说明真能下到东西
            resp = evidence.get("response") or ""
            if len(resp) > 200:
                return "high", "敏感文件可下载且已取得内容，危害可确认"
            return "medium", "敏感文件返回 200，但未取到完整内容"
        return "medium", "敏感路径存在，状态码不足以确认可读取"

    # ── 高危等级兜底 ─────────────────────────────────────
    # critical/high 即使证据不全，也不该标 low —— 漏掉一个 RCE 比多几条
    # 待确认记录危险得多。但要看引擎：如果有多引擎交叉已在上面返回了。
    if sev in ("critical", "high"):
        return "medium", f"{sev} 级单引擎检出，建议人工复核"

    # ── 其余 ─────────────────────────────────────────────
    if "[200]" in title:
        return "medium", "路径可访问，未见敏感内容"

    return "low", "证据不足，仅作线索"


def summarize(confidence: str) -> str:
    """给报告用的一句话解释。"""
    return {
        "high": "高置信度：有客观证据支撑，可直接作为结论",
        "medium": "中置信度：证据自洽但单一来源，建议复核后使用",
        "low": "低置信度：仅确认存在性，需人工验证后再决定是否上报",
    }.get(confidence, "未评估")
