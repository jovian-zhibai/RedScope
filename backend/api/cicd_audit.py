"""CI/CD 供应链静态检测。

针对 GitHub Actions 工作流做静态审计，覆盖 2024-2026 年最高发的几类入口：

1. `pull_request_target` + 检出 PR 代码 → fork PR 可拿 secrets
2. 第三方 action 不锁 commit SHA → 上游 tag 被改即投毒
3. `${{ github.event.* }}` 直接进 `run:` → 脚本注入
4. `permissions` 过宽 → 令牌被滥用
5. 明文密钥 / 危险 shell 写法

只做文本分析，不访问网络、不执行工作流。
"""
from __future__ import annotations

import re
from typing import Any

import yaml
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# 可信的官方 action，允许用 tag（不强制 SHA）
TRUSTED_PREFIXES = ("actions/", "github/")

# 会注入到 shell 的上下文表达式
INJECTABLE_CONTEXT = re.compile(
    r"\$\{\{\s*(github\.(event|head_ref|base_ref)[^}]*|env\.[^}]*|inputs\.[^}]*)\}\}"
)

DANGEROUS_PR_TARGET = re.compile(r"pull_request_target|workflow_run", re.I)


class AuditRequest(BaseModel):
    files: dict[str, str] = Field(
        ..., description="文件名 → 内容，例如 {'.github/workflows/ci.yml': '...'}"
    )


def _finding(rule: str, level: str, file: str, detail: str, evidence: str = "", fix: str = "") -> dict:
    return {
        "rule": rule, "level": level, "file": file,
        "detail": detail, "evidence": evidence.strip()[:300], "fix": fix,
    }


def _audit_one(name: str, text: str) -> list[dict]:
    out: list[dict] = []
    try:
        doc = yaml.safe_load(text)
    except Exception as e:
        return [_finding("YAML_PARSE", "low", name, f"YAML 解析失败：{e}", fix="检查缩进与引号")]

    if not isinstance(doc, dict):
        return out

    # 触发条件
    triggers = doc.get("on") or doc.get(True) or {}
    trigger_names: list[str] = []
    if isinstance(triggers, str):
        trigger_names = [triggers]
    elif isinstance(triggers, list):
        trigger_names = triggers
    elif isinstance(triggers, dict):
        trigger_names = list(triggers.keys())

    is_pr_target = any(DANGEROUS_PR_TARGET.search(str(t)) for t in trigger_names)
    if is_pr_target:
        out.append(_finding(
            "PR_TARGET", "high", name,
            "使用了 pull_request_target / workflow_run：这类工作流在**基础仓库**上下文里跑，能拿到 secrets。",
            evidence=f"on: {trigger_names}",
            fix="确认没有再 checkout PR 的 head；确需执行 PR 代码就用 pull_request + 只读权限。",
        ))

    # 全局权限
    perms = doc.get("permissions")
    if perms in ("write-all", None) and perms != {}:
        if perms == "write-all":
            out.append(_finding("PERM_WRITE_ALL", "high", name,
                                "permissions: write-all，令牌权限过大。",
                                evidence="permissions: write-all",
                                fix="按 job 收窄到 contents: read 等最小集。"))

    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return out

    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        jperms = job.get("permissions")
        if jperms == "write-all":
            out.append(_finding("PERM_WRITE_ALL_JOB", "high", name,
                                f"job `{jname}` 使用 write-all。", fix="收窄权限"))

        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue

        checkouts_pr = False
        for st in steps:
            if not isinstance(st, dict):
                continue
            uses = st.get("uses", "") or ""
            run = st.get("run", "") or ""

            # action 是否锁 SHA
            if uses and "@" in uses:
                repo, ref = uses.split("@", 1)
                repo = repo.strip()
                locked = bool(re.fullmatch(r"[0-9a-f]{40}", ref.strip()))
                if not locked and not repo.startswith(TRUSTED_PREFIXES):
                    out.append(_finding(
                        "ACTION_UNPINNED", "medium", name,
                        f"第三方 action `{repo}` 用的是 tag/branch（{ref}），上游可被改写。",
                        evidence=uses,
                        fix=f"改成完整 commit SHA：{repo}@<40位sha>",
                    ))

            # checkout PR head
            if uses.startswith("actions/checkout") and st.get("with", {}):
                w = st.get("with") or {}
                ref = str(w.get("ref", ""))
                if "pull_request" in ref or "head" in ref or "github.event.pull_request" in ref:
                    checkouts_pr = True
                    if is_pr_target:
                        out.append(_finding(
                            "PR_TARGET_CHECKOUT", "critical", name,
                            "pull_request_target 下检出了 PR 代码：fork PR 可以在基础仓库上下文里执行自己的代码，并能读到 secrets。",
                            evidence=f"uses: {uses}\nref: {ref}",
                            fix="改成 pull_request（受限上下文），或去掉 ref 检出、只做静态分析。",
                        ))

            # 脚本注入
            if run:
                m = INJECTABLE_CONTEXT.search(run)
                if m:
                    out.append(_finding(
                        "SCRIPT_INJECTION", "high", name,
                        f"job `{jname}` 的 run 里直接插值了 `{m.group(0)[:80]}`，可被 PR 标题/分支名注入命令。",
                        evidence=run[:200],
                        fix="先写入 env，再用 \"$VAR\" 引用（不要用 ${{ }} 拼进 shell）。",
                    ))
                if re.search(r"\b(curl|wget)\b[^\n|]*\|\s*(bash|sh)\b", run):
                    out.append(_finding(
                        "CURL_PIPE_SHELL", "medium", name,
                        "把远程脚本直接管道给 shell，来源不可控时等于远程执行。",
                        evidence=run[:200],
                        fix="先下载、校验哈希、再执行。",
                    ))

            env = st.get("env") or {}
            if isinstance(env, dict):
                for k, v in env.items():
                    if re.search(r"(TOKEN|SECRET|PASSWORD|KEY)$", str(k), re.I) and isinstance(v, str) and len(v) > 8:
                        out.append(_finding(
                            "PLAINTEXT_SECRET", "high", name,
                            f"环境变量 `{k}` 疑似明文密钥。",
                            evidence=f"{k}: ****",
                            fix="改用 secrets 引用（${{ secrets.X }}）。",
                        ))
    return out


@router.post("/cicd/audit")
def cicd_audit(req: AuditRequest):
    """审计 GitHub Actions 工作流。只做静态分析。"""
    findings: list[dict] = []
    for name, text in req.files.items():
        findings.extend(_audit_one(name, text))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["level"], 9))
    return {
        "files": len(req.files),
        "total": len(findings),
        "by_level": {
            lv: sum(1 for f in findings if f["level"] == lv)
            for lv in ("critical", "high", "medium", "low")
        },
        "items": findings,
    }


@router.get("/cicd/rules")
def cicd_rules():
    return {
        "rules": [
            {"id": "PR_TARGET_CHECKOUT", "level": "critical", "title": "pull_request_target 下检出 PR 代码"},
            {"id": "PR_TARGET", "level": "high", "title": "使用 pull_request_target / workflow_run"},
            {"id": "SCRIPT_INJECTION", "level": "high", "title": "上下文表达式直接进 run"},
            {"id": "PERM_WRITE_ALL", "level": "high", "title": "write-all 权限"},
            {"id": "PLAINTEXT_SECRET", "level": "high", "title": "疑似明文密钥"},
            {"id": "ACTION_UNPINNED", "level": "medium", "title": "第三方 action 未锁 SHA"},
            {"id": "CURL_PIPE_SHELL", "level": "medium", "title": "curl | bash"},
            {"id": "YAML_PARSE", "level": "low", "title": "YAML 解析失败"},
        ]
    }
