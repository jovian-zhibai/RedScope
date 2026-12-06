"""扫描凭据的对称加密。

问题：scan_tasks.auth_config 里存的是明文密码和 Cookie。
      数据库被拖走 = 客户账号直接泄露，这在等保和渗透交付里都是硬伤。

做法：整包用 Fernet 加密后存一个字符串，形如 {"__enc__": "<token>"}。
      密钥从 SECRET_KEY 派生（PBKDF2），不额外增加部署负担 ——
      客户本来就该把 SECRET_KEY 改掉。

兼容：读取时先看是不是带 __enc__ 标记。
      老库里是明文 dict，照常可用；新写的都加密。
      不做强制迁移，避免升级时因为密钥不一致把历史数据读挂。
"""
import base64
import json
import logging

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

logger = logging.getLogger(__name__)

_ENC_MARK = "__enc__"
# 固定盐：这不是「每用户不同」的场景，而是一个部署一个密钥。
# 换盐等于换密钥，历史数据会全部读不出来。
_SALT = b"redscope-auth-config-v1"


def _fernet(secret: str) -> Fernet:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=_SALT, iterations=200_000)
    key = base64.urlsafe_b64encode(kdf.derive(secret.encode()))
    return Fernet(key)


def seal(obj, secret: str):
    """把 dict 加密成 {"__enc__": token}。空值原样返回。"""
    if not obj:
        return obj
    if not secret:
        logger.warning("SECRET_KEY 为空，凭据将明文存储")
        return obj
    try:
        raw = json.dumps(obj, ensure_ascii=False).encode()
        return {_ENC_MARK: _fernet(secret).encrypt(raw).decode()}
    except Exception as e:
        logger.error(f"凭据加密失败，降级为明文: {e}")
        return obj


def open_(obj, secret: str):
    """解密；不是密文就原样返回（兼容老数据）。"""
    if not isinstance(obj, dict) or _ENC_MARK not in obj:
        return obj
    if not secret:
        logger.error("SECRET_KEY 为空，无法解密凭据")
        return {}
    try:
        raw = _fernet(secret).decrypt(obj[_ENC_MARK].encode())
        return json.loads(raw)
    except InvalidToken:
        logger.error(
            "凭据解密失败：SECRET_KEY 与写入时不一致。"
            "换了 SECRET_KEY 就需要重新录入扫描凭据。"
        )
        return {}
    except Exception as e:
        logger.error(f"凭据解密异常: {e}")
        return {}