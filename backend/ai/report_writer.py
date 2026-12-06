"""AI-powered report writer: generates vulnerability descriptions and fix suggestions."""

from backend.ai.llm_client import get_llm_client

VULN_DESCRIPTION_PROMPT = """你是一名资深渗透测试工程师，正在撰写渗透测试报告。
请根据以下漏洞信息，生成专业的中文漏洞描述，包括:
1. 漏洞概述（2-3句话）
2. 风险影响（攻击者能做什么）
3. 详细修复建议（具体到配置或代码层面）

要求简洁专业，不要使用模板化语言。"""

REPORT_SUMMARY_PROMPT = """你是一名资深渗透测试工程师。请根据以下漏洞统计数据，撰写一段渗透测试报告的"总结与建议"章节。
要求:
- 概述整体安全状况（好/一般/差）
- 指出最关键的风险点
- 给出3-5条优先整改建议
- 语气专业但不夸大风险"""


async def generate_vuln_description(title: str, vuln_type: str, severity: str, raw_detail: str = "") -> dict:
    client = get_llm_client()
    if not client.api_key:
        return {"description": "", "solution": "", "error": "LLM API key not configured"}

    user_msg = f"漏洞名称: {title}\n漏洞类型: {vuln_type}\n严重程度: {severity}\n原始信息: {raw_detail[:1000]}"
    try:
        result = await client.chat(VULN_DESCRIPTION_PROMPT, user_msg)
        parts = result.split("修复建议")
        description = parts[0].strip()
        solution = parts[1].strip() if len(parts) > 1 else ""
        return {"description": description, "solution": solution}
    except Exception as e:
        return {"description": "", "solution": "", "error": str(e)}


def _rule_based_summary(stats: dict) -> str:
    """没配 LLM 时的降级总结。

    之前直接返回空字符串，前端拿到空内容只会显示"AI 助手未配置"，
    等于这个功能在没配 key 的环境里彻底不可用。但实际上「总结与建议」
    完全可以用统计数据按规则写出来 —— 结论一样有依据，而且可复现。
    """
    total = stats.get("total", 0) or 0
    crit = stats.get("critical", 0) or 0
    high = stats.get("high", 0) or 0
    med = stats.get("medium", 0) or 0
    low = stats.get("low", 0) or 0
    fix_rate = stats.get("fix_rate", 0) or 0

    if total == 0:
        return (
            "本次测试未发现可确认的安全问题。\n\n"
            "需要说明的是：未发现问题不等于系统安全。本次测试的范围、时间窗口和"
            "测试深度决定了能覆盖的攻击面，建议结合代码审计与持续监控形成长期防护。"
        )

    # 整体评价按最严重的那一档来定，而不是看数量占比 —— 一个 critical 就足以
    # 说明这个系统当前不适合直接对外。
    if crit > 0:
        judgement = "整体安全状况较差，存在可被直接利用的严重风险"
    elif high > 0:
        judgement = "整体安全状况一般，存在需要尽快处理的高危问题"
    elif med > 0:
        judgement = "整体安全状况中等，未发现高危问题，但仍有需要加固的中危项"
    else:
        judgement = "整体安全状况较好，仅发现少量低危问题"

    lines = [
        f"本次测试共发现 {total} 个安全问题（严重 {crit}、高危 {high}、中危 {med}、低危 {low}），"
        f"当前修复率 {fix_rate}%。{judgement}。",
        "",
        "**关键风险**",
    ]

    if crit > 0:
        lines.append(f"- 严重漏洞 {crit} 个：这类问题通常可直接获取系统权限或敏感数据，应作为第一优先级处理。")
    if high > 0:
        lines.append(f"- 高危漏洞 {high} 个：利用门槛不高，且能造成实质影响，建议在本轮迭代内修复。")
    if med > 0:
        lines.append(f"- 中危漏洞 {med} 个：单独利用影响有限，但与其他问题组合后可能放大风险。")
    if low > 0:
        lines.append(f"- 低危漏洞 {low} 个：属于加固范畴，可在常规迭代中处理。")

    lines += ["", "**整改建议（按优先级）**"]
    advice = []
    if crit > 0:
        advice.append("立即处置严重漏洞：确认业务影响范围，必要时先下线相关功能再修复。")
    if high > 0:
        advice.append("优先修复高危漏洞：补齐身份认证与输入校验，避免直接暴露管理入口。")
    if med > 0 or low > 0:
        advice.append("收敛攻击面：关闭非必要端口与服务，对目录浏览、默认页面等做最小化配置。")
    advice.append("建立基线：把本次发现的问题类型固化为上线前检查项，避免同类问题重复出现。")
    if fix_rate < 100 and total > 0:
        advice.append(f"跟踪闭环：当前修复率 {fix_rate}%，建议按漏洞等级设置整改时限并复测验证。")
    for i, a in enumerate(advice[:5], 1):
        lines.append(f"{i}. {a}")

    return "\n".join(lines)


async def generate_report_summary(stats: dict) -> str:
    client = get_llm_client()
    if not client.api_key:
        # 降级：用规则生成，而不是返回空串让功能变成死功能
        return _rule_based_summary(stats)

    user_msg = (
        f"漏洞总数: {stats.get('total', 0)}\n"
        f"严重: {stats.get('critical', 0)}, 高危: {stats.get('high', 0)}, "
        f"中危: {stats.get('medium', 0)}, 低危: {stats.get('low', 0)}\n"
        f"资产总数: {stats.get('assets', 0)}\n"
        f"修复率: {stats.get('fix_rate', 0)}%\n"
        f"主要漏洞类型: {stats.get('top_types', '')}"
    )
    try:
        return await client.chat(REPORT_SUMMARY_PROMPT, user_msg)
    except Exception:
        return ""
