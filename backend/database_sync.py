"""Shared sync database session for Celery tasks and sync operations."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.config import get_settings

settings = get_settings()
# 同步连接走 psycopg2（requirements 已装 psycopg2-binary）。
# 不能只去掉 +asyncpg：SQLAlchemy 2.0 遇到裸 postgresql:// 会默认挑 psycopg3，
# 而镜像里没有 psycopg（只有 psycopg2-binary），导入期就会 ModuleNotFoundError。
_sync_url = settings.database_url.replace("+asyncpg", "+psycopg2")
sync_engine = create_engine(_sync_url, pool_size=3, max_overflow=3)
SyncSession = sessionmaker(sync_engine)
