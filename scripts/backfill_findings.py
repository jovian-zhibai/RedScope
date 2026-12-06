#!/usr/bin/env python3
"""回填历史漏洞的 detail / solution / confidence。

为什么需要：confidence 和 detail 是后加的字段，之前扫出来的漏洞这两列是空的。
客户升级部署后，历史漏洞在界面上会显示空白 —— 那些也是客户的资产，
不该因为工具升级就变成"没有详情"。

回填逻辑（与在线扫描一致，不引入新规则）：
  1. detail/solution 为空 → 按 vuln_type 从内置知识库补
  2. confidence 为空     → 按 confidence.assess 重算
     （跨引擎命中数按库里已有的同 title 不同 found_by 统计）

用法：
    python3 scripts/backfill_findings.py           # 预览，不写库
    python3 scripts/backfill_findings.py --apply   # 实际写入

在 backend 容器里跑才能拿到完整依赖：
    docker exec -it redscope-backend-1 python3 /app/../scripts/backfill_findings.py
或者挂载源码后用容器内的 python 执行（见 README）。
"""
import sys
import os

sys.path.insert(0, "/app")

from sqlalchemy import select, func
from backend.database_sync import SyncSession
from backend.models.finding import Finding
from backend.core.vuln_details import enrich
from backend.core.confidence import assess


def main():
    apply = "--apply" in sys.argv
    db = SyncSession()
    try:
        findings = db.execute(
            select(Finding).where(Finding.deleted_at.is_(None))
        ).scalars().all()

        print(f"共 {len(findings)} 条漏洞记录")
        print(f"模式: {'写入' if apply else '预览（加 --apply 才写）'}\n")

        changed_detail = 0
        changed_conf = 0

        for f in findings:
            # ── 1. 补 detail / solution ──────────────────
            need_detail = not f.detail or not f.solution
            if need_detail:
                extra = enrich(f.vuln_type, f.title or "")
                new_detail = f.detail or extra.get("detail")
                new_solution = f.solution or extra.get("solution")
                if new_detail or new_solution:
                    changed_detail += 1
                    if apply:
                        f.detail = new_detail
                        f.solution = new_solution
                    else:
                        print(f"[detail] #{f.id} {f.vuln_type or '-'} "
                              f"-> {'补 detail' if new_detail else ''} "
                              f"{'补 solution' if new_solution else ''}")
                elif not f.detail:
                    print(f"[skip]   #{f.id} vuln_type={f.vuln_type!r} 知识库无对应条目")

            # ── 2. 重算 confidence ───────────────────────
            # 用 confidence_reason 判空而不是 confidence：
            # 旧记录的 confidence 是 ORM 默认值 'medium'，看着像算过其实没有。
            # reason 只有真正跑过 assess 才会有。
            if not f.confidence_reason:
                others = db.execute(
                    select(func.count(Finding.id.distinct())).where(
                        Finding.project_id == f.project_id,
                        Finding.title == f.title,
                        Finding.found_by != f.found_by,
                        Finding.deleted_at.is_(None),
                    )
                ).scalar() or 0

                payload = {
                    "title": f.title,
                    "severity": f.severity,
                    "evidence": f.evidence if isinstance(f.evidence, dict) else {},
                    "host": (f.evidence or {}).get("host") if isinstance(f.evidence, dict) else "",
                    "matched_cve": (f.evidence or {}).get("matched_cve") if isinstance(f.evidence, dict) else "",
                }
                conf, reason = assess(payload, cross_engine_hits=1 + others)
                changed_conf += 1
                if apply:
                    f.confidence = conf
                    f.confidence_reason = reason
                else:
                    print(f"[conf]   #{f.id} -> {conf} | {reason[:60]}")

        if apply:
            db.commit()
            print(f"\n✓ 已写入：detail/solution {changed_detail} 条，confidence {changed_conf} 条")
        else:
            print(f"\n预览结果：待补 detail/solution {changed_detail} 条，待补 confidence {changed_conf} 条")
            print("确认无误后加 --apply 实际写入")
    finally:
        db.close()


if __name__ == "__main__":
    main()
