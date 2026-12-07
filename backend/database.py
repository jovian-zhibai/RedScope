import logging

logger = logging.getLogger(__name__)

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import text
from backend.config import get_settings


settings = get_settings()
engine = create_async_engine(settings.database_url, echo=settings.debug, pool_size=5, max_overflow=5)
async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncSession:
    async with async_session() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # create_all 只建缺的表，不会给已有表补列。
        # 老库升级上来时这些列不存在，显式 ALTER 一下（幂等）。
        await conn.execute(text(
            "ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS auth_config JSONB"
        ))

    await _ensure_default_admin()


async def _ensure_default_admin():
    from sqlalchemy import select
    from backend.models.user import User
    import secrets
    import os

    async with async_session() as db:
        result = await db.execute(select(User).where(User.role == "admin"))
        if result.scalar_one_or_none():
            return

        from passlib.context import CryptContext
        pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

        # 优先用外部注入的密码（CI 需要可复现），否则随机生成
        injected = (getattr(settings, "admin_initial_password", "") or "").strip()
        password = injected or secrets.token_urlsafe(16)

        admin = User(
            username="admin",
            password_hash=pwd_context.hash(password),
            display_name="系统管理员",
            role="admin",
            is_active=True,
        )
        db.add(admin)
        await db.commit()

        # 先打日志：容器里 /app/data 可能是只读挂载或属主不对，
        # 写文件失败不能让密码彻底丢失（CI 里就踩过这个坑）
        print(f"[RedScope] 已创建管理员 admin，初始密码: {password}", flush=True)
        print("[RedScope] 登录后请立即修改密码", flush=True)

        # 初始密码文件：新建管理员时就要写（否则新部署拿不到密码）。
        #
        # 唯一要防的是「初始化的是别的库」：跑测试时 init_db() 会连 redscope_test，
        # 却把同一个 /app/data/init-password 覆盖成测试库的随机密码 ——
        # 主库管理员没变，照着文件登录直接 401。用库名后缀 _test 识别，
        # 或用 INIT_PASSWORD_FILE 显式指到别处。
        password_file = os.environ.get("INIT_PASSWORD_FILE") or "/app/data/init-password"
        current_db_name = str(getattr(settings, "database_url", "") or "").rsplit("/", 1)[-1].split("?")[0]
        is_test_db = current_db_name.endswith("_test")
        wrote_file = False
        if is_test_db and not os.environ.get("INIT_PASSWORD_FILE"):
            print(f"[RedScope] 当前库是测试库（{current_db_name}），不写初始密码文件", flush=True)
        else:
            try:
                os.makedirs(os.path.dirname(password_file), exist_ok=True)
                with open(password_file, "w") as f:
                    f.write(
                        f"RedScope 管理员初始密码\n用户名: admin\n密码: {password}\n\n请登录后立即修改密码！\n"
                    )
                os.chmod(password_file, 0o600)
                wrote_file = True
                print(f"[RedScope] 密码同时写入 {password_file}（权限 600）", flush=True)
            except Exception as e:
                print(f"[RedScope] 密码文件写入失败（不影响登录，用上面的密码）: {e}", flush=True)

        from backend.core.error_handler import logger
        logger.info("="*50)
        logger.info("  默认管理员已创建")
        logger.info("  用户名: admin")
        if wrote_file:
            logger.info(f"  密码已写入: {password_file}")
        else:
            logger.info(f"  密码文件保留原样: {password_file}")
        logger.info("  查看: cat data/init-password")
        logger.info("="*50)
