#!/usr/bin/env python3
"""误报分析：从人工标记里反推规则该改哪里。

标记误报本身不产生价值，产生价值的是「标记之后知道该改哪条规则」。
这个脚本回答三个问题：

  1. 哪些引擎的误报最多       → 该收紧哪个解析器
  2. 高置信度却被标误报的     → 置信度规则算错了，必须修
  3. 低置信度却被确认的       → 规则太保守，漏掉了真漏洞

用法：
    python3 scripts/fp_analysis.py
    python3 scripts/fp_analysis.py --project 17   # 只看某个项目

数据来源是 is_false_positive / is_verified 两个字段（前端已有标记入口）。
"""
import sys
import os
from collections import Counter, defaultdict

sys.path.insert(0, "/app")

from sqlalchemy import select
from backend.database_sync import SyncSession
from backend.models.finding import Finding


def bar(n, total, width=28):
    filled = int(width * n / total) if total else 0
    return "█" * filled + "·" * (width - filled)


def main():
    project_id = None
    if "--project" in sys.argv:
        project_id = int(sys.argv[sys.argv.index("--project") + 1])

    db = SyncSession()
    try:
        q = select(Finding).where(Finding.deleted_at.is_(None))
        if project_id:
            q = q.where(Finding.project_id == project_id)
        findings = db.execute(q).scalars().all()

        if not findings:
            print("没有数据")
            return

        total = len(findings)
        fps = [f for f in findings if f.is_false_positive]
        confirmed = [f for f in findings if f.is_verified and not f.is_false_positive]
        unmarked = [f for f in findings if not f.is_false_positive and not f.is_verified]

        print(f"共 {total} 条漏洞")
        print(f"  误报 {len(fps):>3} 条  ({len(fps)*100//total}%)")
        print(f"  确认 {len(confirmed):>3} 条  ({len(confirmed)*100//total}%)")
        print(f"  未标 {len(unmarked):>3} 条  ({len(unmarked)*100//total}%)")

        if not fps and not confirmed:
            print("\n还没有人工标记。标一批之后再来分析，才能看出规则该往哪调。")
            return

        # ── 1. 按引擎看误报率 ──────────────────────
        print("\n" + "=" * 60)
        print("1. 哪个引擎的误报最多")
        print("=" * 60)
        by_engine = defaultdict(lambda: [0, 0])   # engine -> [误报, 总数]
        for f in findings:
            e = f.found_by or "未知"
            by_engine[e][1] += 1
            if f.is_false_positive:
                by_engine[e][0] += 1
        for e, (fp, tot) in sorted(by_engine.items(), key=lambda x: -x[1][0]):
            rate = fp * 100 // tot if tot else 0
            flag = "  ← 该收紧" if rate >= 30 else ""
            print(f"  {e:<12} {fp:>3}/{tot:<3} ({rate:>3}%)  {bar(fp, tot)}{flag}")

        # ── 2. 高置信度却被标误报（规则算错了）──────
        print("\n" + "=" * 60)
        print("2. 高置信度却被标误报 —— 置信度规则算错了")
        print("=" * 60)
        bad_high = [f for f in fps if f.confidence == "high"]
        if not bad_high:
            print("  没有。high 档的判定是可信的。")
        else:
            print(f"  {len(bad_high)} 条 high 被判误报，这些规则的权重需要下调：\n")
            for f in bad_high[:10]:
                print(f"    #{f.id} [{f.found_by}] {f.title[:44]}")
                print(f"      依据: {f.confidence_reason or '-'}")

        # ── 3. 低置信度却被确认（规则太保守）────────
        print("\n" + "=" * 60)
        print("3. 低置信度却被确认 —— 规则太保守，会漏")
        print("=" * 60)
        bad_low = [f for f in confirmed if f.confidence == "low"]
        if not bad_low:
            print("  没有。low 档确实只是线索。")
        else:
            print(f"  {len(bad_low)} 条 low 被确认是真漏洞，这类信号该提档：\n")
            for f in bad_low[:10]:
                print(f"    #{f.id} [{f.found_by}] {f.title[:44]}")
                print(f"      依据: {f.confidence_reason or '-'}")

        # ── 4. 误报集中在什么类型 ────────────────
        if fps:
            print("\n" + "=" * 60)
            print("4. 误报集中在哪些漏洞类型")
            print("=" * 60)
            by_type = Counter(f.vuln_type or "未分类" for f in fps)
            for t, n in by_type.most_common(8):
                print(f"  {t:<16} {n:>3} 条  {bar(n, len(fps))}")

        # ── 5. 小结 ────────────────────────────
        print("\n" + "=" * 60)
        print("怎么用这些数")
        print("=" * 60)
        if by_engine:
            worst = max(by_engine.items(), key=lambda x: x[1][0] / max(x[1][1], 1))
            if worst[1][0]:
                print(f"  · {worst[0]} 的误报率最高，先去改它的解析规则")
        if bad_high:
            print(f"  · 有 {len(bad_high)} 条 high 是假的，必须下调对应规则权重")
        if bad_low:
            print(f"  · 有 {len(bad_low)} 条 low 是真的，这类证据可以提档")
        if not (bad_high or bad_low):
            print("  · 置信度和人工判断一致，规则目前是准的")
    finally:
        db.close()


if __name__ == "__main__":
    main()
