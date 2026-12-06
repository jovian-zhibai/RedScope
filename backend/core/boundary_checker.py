"""Boundary checker: validates all scan targets against project scope rules."""

import ipaddress
import re
from datetime import datetime, time
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.models.project import Project, ScopeRule
from backend.models.scan_task import BoundaryViolation


class BoundaryCheckResult:
    def __init__(self, allowed: bool, reason: str = ""):
        self.allowed = allowed
        self.reason = reason


def _extract_host(target: str) -> str:
    """从目标字符串里取出 host（去掉 scheme、端口、路径、userinfo）。

    授权规则里存的是裸 IP 或裸域名，但扫描接口收到的是完整 URL
    （http://1.2.3.4:8080）。不归一化就会出现「明明加了 IP 白名单，
    却报目标不在授权范围内」。

    这里不追求完整 URL 解析（不引 urllib，避免异常分支），只处理这几种：
        http://1.2.3.4:8080/path  -> 1.2.3.4
        1.2.3.4:8080              -> 1.2.3.4
        [::1]:8080                -> ::1
        example.com/api           -> example.com
    """
    s = (target or "").strip()
    if not s:
        return ""

    # 去 scheme
    if "://" in s:
        s = s.split("://", 1)[1]

    # 去 userinfo
    if "@" in s:
        s = s.rsplit("@", 1)[1]

    # 去 path/query/fragment
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]

    # IPv6 字面量 [::1]:8080
    if s.startswith("["):
        end = s.find("]")
        return s[1:end] if end > 0 else s

    # 去端口（只在「一个冒号」时切，IPv6 裸写有多个冒号）
    if s.count(":") == 1:
        s = s.split(":", 1)[0]

    return s.lower()


class BoundaryChecker:
    def __init__(self, project: Project, rules: list[ScopeRule]):
        self.project = project
        self.include_rules = [r for r in rules if r.rule_type == "include" and r.is_active]
        self.exclude_rules = [r for r in rules if r.rule_type == "exclude" and r.is_active]

    def check_target(self, target: str, port: int | None = None) -> BoundaryCheckResult:
        if self.project.mode == "research":
            if self._is_public_ip(target):
                return BoundaryCheckResult(False, f"研究模式禁止扫描公网 IP: {target}。如需测试公网目标，请切换到实战模式并配置授权。")
            return BoundaryCheckResult(True)

        if self.project.mode == "range":
            return BoundaryCheckResult(True)

        # Combat mode: strict checking
        if self.project.auth_end_date and datetime.now().date() > self.project.auth_end_date:
            return BoundaryCheckResult(False, "授权已过期")

        if self.project.time_window_start and self.project.time_window_end:
            now = datetime.now().time()
            if not self._in_time_window(now, self.project.time_window_start, self.project.time_window_end):
                return BoundaryCheckResult(False, f"当前时间不在允许的测试窗口内 ({self.project.time_window_start}-{self.project.time_window_end})")

        for rule in self.exclude_rules:
            if self._match_rule(target, port, rule):
                return BoundaryCheckResult(False, f"目标命中黑名单: {rule.target_value} ({rule.description or ''})")

        if not self.include_rules:
            return BoundaryCheckResult(False, "实战模式未设置白名单")

        for rule in self.include_rules:
            if self._match_rule(target, port, rule):
                return BoundaryCheckResult(True)

        return BoundaryCheckResult(False, f"目标 {target} 不在授权范围内")

    def _match_rule(self, target: str, port: int | None, rule: ScopeRule) -> bool:
        host = _extract_host(target)

        if rule.target_type == "ip":
            return host == rule.target_value

        if rule.target_type == "cidr":
            try:
                network = ipaddress.ip_network(rule.target_value, strict=False)
                return ipaddress.ip_address(host) in network
            except ValueError:
                return False

        if rule.target_type == "ip_range":
            parts = rule.target_value.split("-")
            if len(parts) == 2:
                try:
                    start = ipaddress.ip_address(parts[0].strip())
                    end = ipaddress.ip_address(parts[1].strip())
                    addr = ipaddress.ip_address(host)
                    return start <= addr <= end
                except ValueError:
                    return False

        if rule.target_type == "domain":
            # Escape all regex-special chars except the wildcard *
            escaped = re.escape(rule.target_value).replace(r"\*", r"[a-zA-Z0-9._-]*")
            return bool(re.match(f"^{escaped}$", host, re.IGNORECASE))

        if rule.target_type == "url":
            escaped = re.escape(rule.target_value).replace(r"\*", ".*")
            return bool(re.match(f"^{escaped}$", target, re.IGNORECASE))

        if rule.target_type == "port" and port is not None:
            allowed_ports = self._parse_ports(rule.target_value)
            return port in allowed_ports

        return False

    @staticmethod
    def _is_public_ip(target: str) -> bool:
        try:
            addr = ipaddress.ip_address(target)
            return not (addr.is_private or addr.is_loopback or addr.is_link_local)
        except ValueError:
            return False

    @staticmethod
    def _in_time_window(now: time, start: time, end: time) -> bool:
        if start <= end:
            return start <= now <= end
        # Overnight window (e.g., 22:00 - 06:00)
        return now >= start or now <= end

    @staticmethod
    def _parse_ports(port_str: str) -> set[int]:
        ports = set()
        for part in port_str.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-")
                ports.update(range(int(start), int(end) + 1))
            else:
                ports.add(int(part))
        return ports


async def load_boundary_checker(db: AsyncSession, project_id: int) -> BoundaryChecker:
    project = await db.get(Project, project_id)
    if not project:
        raise ValueError(f"Project {project_id} not found")
    result = await db.execute(
        select(ScopeRule).where(ScopeRule.project_id == project_id)
    )
    rules = list(result.scalars().all())
    return BoundaryChecker(project, rules)


async def log_violation(
    db: AsyncSession,
    project_id: int,
    target: str,
    violation_type: str,
    detail: str,
    scan_task_id: int | None = None,
):
    violation = BoundaryViolation(
        project_id=project_id,
        scan_task_id=scan_task_id,
        target=target,
        violation_type=violation_type,
        detail=detail,
    )
    db.add(violation)
    await db.flush()
