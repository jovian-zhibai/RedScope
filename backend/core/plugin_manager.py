"""Plugin manager: loads, validates, and manages tool plugins."""

import os
import logging
from pathlib import Path
from dataclasses import dataclass, field
import yaml
from backend.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class PluginInput:
    name: str
    type: str  # string / boolean / select / integer
    required: bool = False
    default: str | None = None
    description: str = ""
    options: list[str] = field(default_factory=list)


@dataclass
class PluginProxy:
    supported: bool = False
    flag: str = ""  # e.g., "-proxy {proxy_url}"


@dataclass
class PluginAuth:
    """容器引擎的认证注入方式。

    为什么各引擎要自己声明：Cookie 参数的写法完全不同 ——
    nuclei/httpx/ffuf 是 -H "Cookie: x"，dirsearch 是 --header，
    sqlmap 是 --cookie="x"。写死在代码里等于每个引擎加一个 if。
    """
    supported: bool = False
    flag: str = ""  # e.g., '-H "Cookie: {cookie}"'



@dataclass
class PluginConfig:
    name: str
    display_name: str
    version: str = ""
    description: str = ""
    category: str = "custom"
    language: str = ""
    # Docker config
    docker_image: str = ""
    docker_build: str = ""
    # Local config
    local_binary: str = ""
    local_check_command: str = ""
    # Execution
    command: str = ""
    inputs: list[PluginInput] = field(default_factory=list)
    # Output
    output_format: str = "text"
    output_path: str = "/output/result.txt"
    parser: str = ""
    provides: list[str] = field(default_factory=list)
    # Proxy
    proxy: PluginProxy = field(default_factory=PluginProxy)
    # Auth
    auth: PluginAuth = field(default_factory=PluginAuth)
    # 是否启用。列表和扫描都要看这个字段 ——
    # 之前页面上开关能点、状态也显示，但扫描时压根不检查，
    # 客户以为禁用了 nmap，实际每次扫描都还在跑。
    enabled: bool = True


class PluginManager:
    def __init__(self):
        self._plugins: dict[str, PluginConfig] = {}
        settings = get_settings()
        self.plugins_dir = Path(settings.plugins_dir)

    def load_all(self):
        for subdir in ["builtin", "custom"]:
            plugin_dir = self.plugins_dir / subdir
            if not plugin_dir.exists():
                continue
            for yaml_file in sorted(plugin_dir.glob("*.yaml")):
                # 跳过 macOS 的 AppleDouble 元数据文件（._nuclei.yaml）。
                # 从 Mac 打包/同步过来的目录里必然有它们，是二进制，按 YAML
                # 解析会报 'utf-8' codec can't decode byte 0xa3。这类文件不是
                # 插件，静默跳过即可 —— 报 warning 只会污染日志。
                if yaml_file.name.startswith("._"):
                    continue
                try:
                    config = self._parse_yaml(yaml_file)
                    self._plugins[config.name] = config
                except Exception as e:
                    logger.warning(f"Failed to load plugin {yaml_file}: {e}")

    def _parse_yaml(self, path: Path) -> PluginConfig:
        with open(path) as f:
            raw = yaml.safe_load(f)

        p = raw.get("plugin", raw)

        inputs = []
        for inp in p.get("inputs", []):
            inputs.append(PluginInput(
                name=inp["name"],
                type=inp.get("type", "string"),
                required=inp.get("required", False),
                default=inp.get("default"),
                description=inp.get("description", ""),
                options=inp.get("options", []),
            ))

        docker = p.get("docker", {})
        local = p.get("local", {})
        # 兼容两种写法：标准的 output: {format, path}，和早期插件的扁平
        # output_format / output_path。TLS 和 SSRF 两个插件就是按扁平写的，
        # 结果 path 读不到退化成 result.txt，引擎写 result.json 永远找不到 ——
        # 「引擎完成 1 条发现」但入库 0 条，排查了两轮才发现是 yaml 结构。
        output = p.get("output", {}) or {}
        if not output.get("path") and p.get("output_path"):
            output = {
                "format": p.get("output_format", "json"),
                "path": p["output_path"],
                "parser": output.get("parser", ""),
            }
        proxy_raw = p.get("proxy", {})

        return PluginConfig(
            name=p["name"],
            display_name=p.get("display_name", p["name"]),
            # yaml 里写 enabled: false 的插件（比如 afrog，官方没有可靠
            # Docker 镜像）默认就是关闭的，管理员可以在界面里打开。
            enabled=bool(p.get("enabled", True)),
            version=p.get("version", ""),
            description=p.get("description", ""),
            category=p.get("category", "custom"),
            language=p.get("language", ""),
            docker_image=docker.get("image", ""),
            docker_build=docker.get("build", ""),
            local_binary=local.get("binary", ""),
            local_check_command=local.get("check_command", ""),
            command=p.get("command", ""),
            inputs=inputs,
            output_format=output.get("format", "text"),
            output_path=output.get("path", "/output/result.txt"),
            parser=output.get("parser", ""),
            provides=p.get("provides", []),
            auth=PluginAuth(
                supported=bool((p.get("auth") or {}).get("supported", False)),
                flag=(p.get("auth") or {}).get("flag", ""),
            ),
            proxy=PluginProxy(
                supported=proxy_raw.get("supported", False),
                flag=proxy_raw.get("flag", ""),
            ),
        )

    def get_plugin(self, name: str) -> PluginConfig | None:
        return self._plugins.get(name)

    def set_enabled(self, name: str, enabled: bool) -> bool:
        """改内存里的启用状态（和数据库配套调用）。"""
        p = self.get_plugin(name)
        if not p:
            return False
        p.enabled = bool(enabled)
        return True

    def list_plugins(self) -> list[PluginConfig]:
        return list(self._plugins.values())

    def list_by_category(self, category: str) -> list[PluginConfig]:
        return [p for p in self._plugins.values() if p.category == category]

    def build_command(self, plugin: PluginConfig, params: dict, proxy_url: str | None = None) -> str:
        cmd = plugin.command

        for inp in plugin.inputs:
            if inp.name not in params and inp.default:
                params[inp.name] = inp.default

        for key, value in params.items():
            cmd = cmd.replace(f"{{{key}}}", str(value))

        # 认证注入：需要登录态才能扫到登录后的功能。
        # 匿名扫描只能看到公开页，而公开页恰恰是系统里最安全的部分。
        auth_cookie = params.get("__auth_cookie")
        if auth_cookie and plugin.auth.supported and plugin.auth.flag:
            cookie_flag = plugin.auth.flag.replace("{cookie}", str(auth_cookie))
            cmd = f"{cmd} {cookie_flag}"

        if proxy_url and plugin.proxy.supported:
            proxy_flag = plugin.proxy.flag.replace("{proxy_url}", proxy_url)
            cmd = f"{cmd} {proxy_flag}"

        import re
        # Remove flags whose values are unreplaced placeholders (e.g. "-tags {tags}")
        # Only match flags that start with a letter after the dash, to avoid matching port ranges like -10000
        cmd = re.sub(r'-[a-zA-Z][\w-]*\s+\{[^}]+\}', '', cmd)
        cmd = re.sub(r'\{[^}]+\}', '', cmd).strip()
        cmd = re.sub(r'\s+', ' ', cmd)

        return cmd


plugin_manager = PluginManager()