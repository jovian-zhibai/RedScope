#!/bin/bash
# RedScope PostgreSQL backup script
# Usage: ./backup.sh [backup_dir]
# Recommended: add to crontab for daily backups
#   0 3 * * * /path/to/backup.sh /path/to/backups

BACKUP_DIR="${1:-./backups}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/redscope_$TIMESTAMP.sql.gz"

mkdir -p "$BACKUP_DIR"

# Get DB container name
DB_CONTAINER=$(docker compose ps -q db 2>/dev/null)
if [ -z "$DB_CONTAINER" ]; then
    echo "[ERROR] Database container not found. Is docker compose running?"
    exit 1
fi

echo "[INFO] Starting backup at $(date)"
DB_USER="${POSTGRES_USER:-redscope}"
docker exec "$DB_CONTAINER" pg_dump -U "$DB_USER" redscope | gzip > "$BACKUP_FILE"

if [ $? -eq 0 ]; then
    SIZE=$(du -h "$BACKUP_FILE" | cut -f1)
    echo "[OK] Backup saved: $BACKUP_FILE ($SIZE)"
else
    echo "[ERROR] Backup failed"
    rm -f "$BACKUP_FILE"
    exit 1
fi

# Keep only last 30 backups
ls -t "$BACKUP_DIR"/redscope_*.sql.gz 2>/dev/null | tail -n +31 | xargs rm -f 2>/dev/null
KEPT=$(ls "$BACKUP_DIR"/redscope_*.sql.gz 2>/dev/null | wc -l)
echo "[INFO] Retention: keeping $KEPT backups (max 30)"
echo "[INFO] Backup complete at $(date)"

# ── 报告文件 ────────────────────────────────────────────────
# 只备数据库是不够的：交付给客户的 docx 在容器卷里，
# 恢复完数据库但没有报告文件，客户要的报告还是拿不出来。
REPORT_USER="${REPORT_CONTAINER:-redscope-backend-1}"
REPORT_FILE="$BACKUP_DIR/redscope_reports_$TIMESTAMP.tar.gz"
if docker ps --format '{{.Names}}' | grep -q "^${REPORT_USER}$"; then
    if docker exec "$REPORT_USER" test -d /app/output/reports 2>/dev/null; then
        docker exec "$REPORT_USER" tar czf - -C /app/output reports 2>/dev/null > "$REPORT_FILE" || true
        if [ -s "$REPORT_FILE" ]; then
            echo "[OK] Reports saved: $REPORT_FILE ($(du -h "$REPORT_FILE" | cut -f1))"
        else
            rm -f "$REPORT_FILE"
            echo "[INFO] No report files to back up"
        fi
    fi
fi

# ── 恢复 ────────────────────────────────────────────────────
# 用法：./backup.sh --restore <xxx.sql.gz>
if [ "${1:-}" = "--restore" ]; then
    SRC="${2:-}"
    [ -f "$SRC" ] || { echo "[ERROR] 备份文件不存在: ${SRC:-（未指定）}"; exit 1; }
    echo "⚠️  即将用 $SRC 覆盖当前数据库，现有数据不会自动保留。"
    read -rp "    确认继续？输入 yes: " ans
    [ "$ans" = "yes" ] || { echo "已取消"; exit 0; }
    echo "[INFO] 恢复中..."
    gunzip -c "$SRC" | docker exec -i "$DB_CONTAINER" psql -U "$DB_USER" -d redscope
    echo "[OK] 恢复完成。建议重启服务让缓存失效："
    echo "     docker compose restart backend celery_worker"
fi
