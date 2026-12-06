"""给高频查询字段补索引。

为什么必须做：
    原来只有主键索引，findings 表按 project_id 查是**全表扫描**。
    测试库只有 332 条，感觉不出来；客户一个项目跑几次就是几万条，
    漏洞列表页打开要等好几秒，前端还会超时。

    这类问题不会报错，只是慢 —— 最容易被漏掉的一类性能问题。

幂等：全部用 IF NOT EXISTS，重复执行安全。
"""
import logging

from sqlalchemy import text

logger = logging.getLogger("db_indexes")

# (表, 索引名, 字段列表)
INDEXES = [
    # 漏洞列表：按项目 + 按等级/状态过滤 + 按时间排序，都是列表页的主查询
    ("findings", "ix_findings_project_id", "project_id"),
    ("findings", "ix_findings_project_severity", "project_id, severity"),
    ("findings", "ix_findings_project_fix_status", "project_id, fix_status"),
    ("findings", "ix_findings_created_at", "created_at DESC"),
    ("findings", "ix_findings_is_false_positive", "is_false_positive"),

    # 资产：按项目查、按 host+port 去重
    ("assets", "ix_assets_project_id", "project_id"),
    ("assets", "ix_assets_host_port", "host, port"),
    ("assets", "ix_assets_project_alive", "project_id, is_alive"),

    # 扫描任务：worker 轮询按状态查、列表按项目查
    ("scan_tasks", "ix_scan_tasks_project_id", "project_id"),
    ("scan_tasks", "ix_scan_tasks_status", "status"),
    ("scan_tasks", "ix_scan_tasks_created_at", "created_at DESC"),

    # 引擎执行记录
    ("engine_runs", "ix_engine_runs_scan_task_id", "scan_task_id"),

    # 项目：权限检查每次请求都要按 created_by 过滤
    ("projects", "ix_projects_created_by", "created_by"),
    ("projects", "ix_projects_created_at", "created_at DESC"),

    # 范围规则：每次扫描每个目标都要查
    ("scope_rules", "ix_scope_rules_project_id", "project_id"),

    # 审计日志：按用户/时间查
    ("audit_logs", "ix_audit_logs_created_at", "created_at DESC"),
    ("audit_logs", "ix_audit_logs_user_id", "user_id"),

    # 报告
    ("reports", "ix_reports_project_id", "project_id"),

    # 攻击时间线：报告生成和详情页都按项目+时间查
    ("attack_timeline", "ix_attack_timeline_project_time", "project_id, timestamp"),
]


async def ensure_indexes(engine) -> None:
    """在 init_db 之后调用。失败不阻断启动 —— 索引缺失只是慢，不该让服务起不来。"""
    created = 0
    try:
        async with engine.begin() as conn:
            for table, name, cols in INDEXES:
                try:
                    await conn.execute(text(
                        f'CREATE INDEX IF NOT EXISTS {name} ON {table} ({cols})'
                    ))
                    created += 1
                except Exception as e:
                    # 表可能还没建（首次部署顺序不同），或字段不存在
                    logger.debug(f"[index] {name} 跳过: {e}")
        if created:
            logger.info(f"[index] 已确保 {created} 个索引存在")
    except Exception as e:
        logger.warning(f"[index] 建索引失败（不影响启动）: {e}")