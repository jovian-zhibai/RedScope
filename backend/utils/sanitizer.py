"""输入清洗：防止命令注入与畸形目标。

历史问题：原实现把 ? & = # 也当成危险字符拒绝，导致
「http://target/sqli/?id=1」这种最普通的渗透目标根本提交不进去 ——
目标校验成了功能阻断器。

为什么现在可以放开这些字符：
    扫描命令最终是以 **list** 形式传给 docker SDK 的
    （scan-runner 里 req.command 是 shlex.split 的结果，
     containers.run(command=list) 不经过 shell），
    所以 URL 里的 & ; | 不会被 shell 解释成命令分隔符。

仍然拒绝的字符（换行、反引号、$、重定向）：
    它们在 URL 里基本不出现，留着当兜底 —— 万一将来某条执行路径
    退化成 shell=True，这一层还能挡住最直接的注入。
"""

import re
import shlex

# URL 合法字符 + 常见路径字符。不再排除 ? & = # 这些参数分隔符。
SAFE_TARGET_PATTERN = re.compile(
    r"^[a-zA-Z0-9\.\-\:\/\[\]\_\%\?\&\=\#\+\,\;\~\@\!\$\'\*\(\)]+$"
)

# 真正危险的：会破坏命令结构或跨行注入的字符。
# 注意这里没有 ? & = # ; 这些 URL 常规字符。
DANGEROUS_CHARS = set("\n\r\x00`|><$\\\"'")


def sanitize_target(target: str) -> str:
    target = target.strip()
    if not target:
        raise ValueError("目标不能为空")
    if len(target) > 512:
        raise ValueError("目标长度超过限制（512 字符）")
    if any(c in target for c in DANGEROUS_CHARS):
        raise ValueError(f"目标包含非法字符（换行/管道/重定向）: {target[:80]}")
    if not SAFE_TARGET_PATTERN.match(target):
        raise ValueError(f"目标格式不合法: {target[:80]}")
    return target


def sanitize_targets(targets: list[str]) -> list[str]:
    return [sanitize_target(t) for t in targets]


def safe_shell_split(cmd: str) -> list[str]:
    return shlex.split(cmd)
