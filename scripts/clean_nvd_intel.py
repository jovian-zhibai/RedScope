"""清理 NVD 同步留下的脏数据（可反复跑，默认 dry-run）。

两个问题都来自同步侧，修了同步逻辑之后历史数据还得洗一遍：

1. 已驳回的 CVE —— NVD 会把 vulnStatus=Rejected 的条目也返回，
   描述以 "Rejected reason:" 开头。实测 100 条里 61 条是驳回的。
2. 标题被硬切成半句 —— 旧代码用 description[:200] 当标题，
   列表里全是断在半个单词上的英文。

用法（在 backend 容器里跑）：
    docker exec -e PYTHONPATH=/app redscope-backend-1 python /app/scripts/clean_nvd_intel.py
    docker exec -e PYTHONPATH=/app redscope-backend-1 python /app/scripts/clean_nvd_intel.py --apply
"""
from backend.database_sync import SyncSession
from backend.models.vuln_knowledge import VulnKnowledge


def retitle(db, apply: bool) -> int:
    """把「截断的英文长句」标题改成「编号 · 第一句」。"""
    from backend.intel.nvd_fetcher import _first_sentence

    rows = db.query(VulnKnowledge).filter(VulnKnowledge.source == "nvd").all()
    changed = 0
    for v in rows:
        label = _first_sentence(v.description or "") or (v.affected_software or "")
        new_title = f"{v.cve_id} · {label}" if label else (v.cve_id or v.title)
        if new_title != v.title:
            changed += 1
            if apply:
                v.title = new_title
    return changed


def main(apply: bool = False):
    with SyncSession() as db:
        rows = (
            db.query(VulnKnowledge)
            .filter(VulnKnowledge.source == "nvd")
            .filter(
                (VulnKnowledge.description.ilike("Rejected reason%"))
                | (VulnKnowledge.title.ilike("%Rejected reason%"))
            )
            .all()
        )
        print(f"命中 {len(rows)} 条已驳回的 NVD 条目，{'删除' if apply else '未删除（dry-run）'}")
        for v in rows[:3]:
            print("  样例:", v.cve_id, "|", (v.title or "")[:50])
        changed = retitle(db, apply)
        print(f"标题需要改写 {changed} 条")
        if apply:
            for v in rows:
                db.delete(v)
            db.commit()
            print("已删除")


if __name__ == "__main__":
    import sys
    main("--apply" in sys.argv)
