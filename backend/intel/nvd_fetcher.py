"""NVD/CVE vulnerability fetcher: syncs latest CVEs from NVD API."""

import httpx
import logging
from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from backend.database_sync import SyncSession
from backend.models.vuln_knowledge import VulnKnowledge

logger = logging.getLogger(__name__)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# CWE → 平台内部的漏洞类型（和扫描引擎、过滤器用的是同一套取值）
CWE_TO_TYPE = {
    "CWE-89": "sqli", "CWE-79": "xss", "CWE-78": "rce", "CWE-77": "rce",
    "CWE-94": "rce", "CWE-502": "deserialization", "CWE-22": "traversal",
    "CWE-434": "upload", "CWE-918": "ssrf", "CWE-352": "csrf",
    "CWE-287": "authbypass", "CWE-306": "unauthorized", "CWE-798": "weak_password",
    "CWE-521": "weak_password", "CWE-200": "infoleak", "CWE-269": "privesc",
    "CWE-119": "overflow", "CWE-125": "overflow", "CWE-787": "overflow",
    "CWE-416": "uaf", "CWE-476": "nullptr",
}


def _first_sentence(text: str, limit: int = 120) -> str:
    """取第一句，不把单词切断。

    之前标题是 description[:200] —— 一句英文被硬切在中间，列表里全是
    「...versions through 2.018 for Perl allow a remote client to reach an app handler that a」
    这种没有闭合的句子。这里按句号断，断不了就按单词边界断。
    """
    text = (text or "").strip()
    if not text:
        return ""
    # 英文句号要跟空格才算断句（避免把 2.018 当成句号）
    for sep in (". ", "。", "! ", "? "):
        idx = text.find(sep)
        if 20 <= idx <= limit:
            return text[: idx + 1].strip()
    if len(text) <= limit:
        return text
    cut = text[:limit]
    if " " in cut:
        cut = cut[: cut.rfind(" ")]
    return cut.rstrip(",;:") + "…"


def _cpe_facts(cve_data: dict) -> tuple[str, str, str]:
    """从 configurations 里取 (vendor, product, version)。

    NVD 的软件/厂商信息只在这里，不取的话列表和详情里「影响软件」永远是空的。
    """
    for conf in cve_data.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                criteria = match.get("criteria", "")
                parts = criteria.split(":")
                if len(parts) >= 6 and parts[3] and parts[3] != "*":
                    vendor = parts[3].replace("_", " ")
                    product = parts[4].replace("_", " ")
                    version = "" if parts[5] in ("*", "-") else parts[5]
                    return vendor, product, version
    return "", "", ""


def _cwe_type(cve_data: dict) -> str:
    for w in cve_data.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            value = (d.get("value") or "").upper()
            if value in CWE_TO_TYPE:
                return CWE_TO_TYPE[value]
    return ""


def _score_and_severity(cve_data: dict) -> tuple[float | None, str]:
    """CVSS 有三个版本，老 CVE 只有 v2 —— 只读 v31 会让一批老漏洞全变 medium。"""
    metrics = cve_data.get("metrics", {}) or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        data = entries[0].get("cvssData", {}) or {}
        score = data.get("baseScore")
        sev = (data.get("baseSeverity") or entries[0].get("baseSeverity") or "").lower()
        return score, (sev if sev in ("critical", "high", "medium", "low") else "medium")
    return None, "medium"


def fetch_latest(days: int = 7, keyword: str = ""):
    params = {
        "pubStartDate": (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT00:00:00.000"),
        "pubEndDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT23:59:59.999"),
        "resultsPerPage": 100,
    }
    if keyword:
        params["keywordSearch"] = keyword

    try:
        with httpx.Client(timeout=30) as client:
            resp = client.get(NVD_API, params=params)
            resp.raise_for_status()
            data = resp.json()
    except Exception as e:
        logger.warning(f"NVD fetch failed: {e}")
        return

    with SyncSession() as db:
        for item in data.get("vulnerabilities", []):
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id", "")

            existing = db.execute(select(VulnKnowledge).where(VulnKnowledge.cve_id == cve_id)).scalar_one_or_none()
            if existing:
                continue

            descriptions = cve_data.get("descriptions", [])
            desc_en = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

            # NVD 会把「已驳回」的 CVE 也返回（vulnStatus=Rejected，描述以
            # "Rejected reason:" 开头）。这类不是漏洞，收进来只会污染情报库 ——
            # 实测 100 条里 61 条是驳回的，标题全成了「Rejected via bulk action」。
            if (cve_data.get("vulnStatus") or "").lower() == "rejected" or desc_en.lower().startswith("rejected reason"):
                continue

            cvss_score, severity = _score_and_severity(cve_data)
            refs = [r.get("url", "") for r in cve_data.get("references", [])]
            vendor, product, version = _cpe_facts(cve_data)
            vuln_type = _cwe_type(cve_data)

            # 标题只放「编号 + 一句话」，完整英文原文留在描述里。
            # 原来的写法把 200 字描述硬切进标题，列表里全是断在半个词上的句子。
            summary = _first_sentence(desc_en)
            label = product or summary
            vuln = VulnKnowledge(
                cve_id=cve_id,
                title=f"{cve_id} · {label}" if label else cve_id,
                description=desc_en,
                severity=severity,
                cvss_score=cvss_score,
                affected_vendor=vendor or None,
                affected_software=product or None,
                affected_versions=version or None,
                vuln_type=vuln_type or None,
                references=refs,
                source="nvd",
                published_at=datetime.fromisoformat(cve_data.get("published", "").replace("Z", "+00:00")) if cve_data.get("published") else None,
            )
            db.add(vuln)

        db.commit()
