#!/usr/bin/env python3
"""彻底删除软删除的项目及其关联数据。

为什么需要：
    delete_project 是软删（只写 deleted_at），设计上是对的 ——
    客户误删能恢复。但软删的数据一直留在库里：
    漏洞、资产、报告、扫描记录全都还在，占空间也影响「清理测试数据」。

    真删是不可逆的，所以这个脚本默认只预览，加 --apply 才执行。

设计要点：
    projects 被 **23 张表**用外键引用，且全部是 NO ACTION ——
    直接 DELETE 会报外键冲突。所以按 information_schema 动态找子表，
    逐张删干净再删主表。这样以后加了新表也不用改脚本。

    audit_logs 例外：审计日志要留（合规），只把 project_id 置空。

用法：
    docker cp scripts/purge_deleted.py <backend>:/tmp/purge.py
    docker exec <backend> python3 /tmp/purge.py            # 预览
    docker exec <backend> python3 /tmp/purge.py --apply    # 真删
    docker exec <backend> python3 /tmp/purge.py --apply --days 30   # 只删 30 天前的
"""
import argparse
import asyncio
import sys
from datetime import datetime, timedelta

sys.path.insert(0, "/app")

# 审计日志要保留，不能跟着项目删掉
KEEP_TABLES = {"audit_logs"}


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="真正执行删除（默认只预览）")
    ap.add_argument("--days", type=int, default=0,
                    help="只清理 deleted_at 早于 N 天前的项目（0 = 全部）")
    args = ap.parse_args()

    from sqlalchemy import text
    from backend.database import async_session

    async with async_session() as db:
        # 1. 找出待清理项目
        q = "SELECT id, name, deleted_at FROM projects WHERE deleted_at IS NOT NULL"
        params = {}
        if args.days > 0:
            q += " AND deleted_at < :cutoff"
            params["cutoff"] = datetime.now() - timedelta(days=args.days)
        q += " ORDER BY deleted_at DESC"

        rows = (await db.execute(text(q), params)).all()
        if not rows:
            print("没有需要清理的软删项目")
            return

        ids = [r[0] for r in rows]
        print(f"待清理项目: {len(ids)} 个")
        for r in rows[:10]:
            print(f"  #{r[0]} {r[1]}  删除于 {r[2]:%Y-%m-%d %H:%M}")
        if len(rows) > 10:
            print(f"  ... 还有 {len(rows) - 10} 个")

        # 2. 动态找所有引用 projects 的子表
        child_rows = (await db.execute(text("""
            SELECT tc.table_name, kcu.column_name
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name
            JOIN information_schema.constraint_column_usage ccu
              ON tc.constraint_name = ccu.constraint_name
            WHERE tc.constraint_type = 'FOREIGN KEY'
              AND ccu.table_name = 'projects'
            ORDER BY tc.table_name
        """))).all()
        children = [(t, c) for t, c in child_rows]

        # 还有一层间接依赖：这些表不直接掛 project_id，而是掛在
        # scan_tasks / findings / assets 上（实测 engine_runs 和
        # boundary_violations 就是这样，不处理会报 scan_tasks_project_id_fkey）。
        indirect = {
            "engine_runs": ("scan_task_id", "scan_tasks"),
            "boundary_violations": ("scan_task_id", "scan_tasks"),
            "attack_chain_steps": ("finding_id", "findings"),
            "attack_timeline": ("related_finding_id", "findings"),
            "checklist_results": ("finding_id", "findings"),
            "compromised_hosts": ("entry_finding_id", "findings"),
            "risk_acceptances": ("finding_id", "findings"),
            "screenshots": ("finding_id", "findings"),
        }

        # 3. 统计每张子表的行数
        print(f"\n关联数据（{len(children)} 张表）:")
        total = 0
        for tbl, col in children:
            cnt = await db.scalar(
                text(f'SELECT count(*) FROM "{tbl}" WHERE "{col}" = ANY(:ids)'),
                {"ids": ids},
            ) or 0
            total += cnt
            if cnt:
                mark = "（保留，置空）" if tbl in KEEP_TABLES else ""
                print(f"  {tbl:22} {cnt:5} 行 {mark}")

        print(f"\n合计 {total} 行关联记录")

        if not args.apply:
            print("\n这是预览。确认无误后加 --apply 执行真删（不可恢复）。")
            return

        # 3.5 先清间接依赖（它们掛在 scan_tasks / findings / assets 上）
        for tbl, (col, parent) in indirect.items():
            try:
                await db.execute(
                    text(f'DELETE FROM "{tbl}" WHERE "{col}" IN '
                         f'(SELECT id FROM "{parent}" WHERE project_id = ANY(:ids))'),
                    {"ids": ids},
                )
                await db.commit()
            except Exception:
                # 表可能不存在（版本差异），不影响主流程
                await db.rollback()

        # 4. 按序删除。
        #    表之间还有相互依赖（findings.asset_id → assets），
        #    单纯按 projects 外键列删会撞上 `findings_asset_id_fkey`。
        #    所以多轮重试：每轮把能删的删掉（各自提交），
        #    删不掉的留到下一轮，直到没有进展。这样不管以后加多少张表都能清干净。
        import logging
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

        remaining = [t for t, _ in children if t not in KEEP_TABLES]
        deleted_total = 0

        # 审计日志先置空（它不阻塞别人，但要脱离即将删除的项目）
        for tbl, col in children:
            if tbl in KEEP_TABLES:
                await db.execute(
                    text(f'UPDATE "{tbl}" SET "{col}" = NULL WHERE "{col}" = ANY(:ids)'),
                    {"ids": ids},
                )

        for round_no in range(1, 8):
            if not remaining:
                break
            progressed = []
            for tbl in remaining:
                col = next(c for t_, c in children if t_ == tbl)
                try:
                    await db.execute(
                        text(f'DELETE FROM "{tbl}" WHERE "{col}" = ANY(:ids)'),
                        {"ids": ids},
                    )
                    await db.commit()
                    progressed.append(tbl)
                except Exception:
                    # 外键还没放开（有下游表引用它），下一轮再来
                    await db.rollback()
            if not progressed:
                print(f"\n⚠️  第 {round_no} 轮没有进展，剩余: {', '.join(remaining)}")
                break
            deleted_total += len(progressed)
            remaining = [t for t in remaining if t not in progressed]

        try:
            await db.execute(text("DELETE FROM projects WHERE id = ANY(:ids)"), {"ids": ids})
            await db.commit()
        except Exception as e:
            await db.rollback()
            print(f"\n✗ 删项目失败（还有表没清干净）: {e}")
            print(f"   剩余: {', '.join(remaining)}")
            return

        print(f"\n✓ 已删除 {len(ids)} 个项目，{deleted_total} 张表，累计 {total} 行关联记录")


if __name__ == "__main__":
    asyncio.run(main())