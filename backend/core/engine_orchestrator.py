"""Engine orchestrator: dispatches scan jobs to the isolated scan-runner service.
Backend NEVER touches Docker directly — all container operations go through
the scan-runner HTTP API, achieving full architectural isolation."""

import asyncio
import os
import shlex
import uuid
from pathlib import Path
import httpx
from backend.config import get_settings
from backend.core.plugin_manager import PluginConfig, plugin_manager
from backend.utils.sanitizer import sanitize_target
from backend.core.error_handler import logger

def _form_login_cookie(login_url: str, user: str, password: str,
                       security: str | None, targets: list[str] | None) -> str:
    """用表单登录换一个 Cookie 串，供容器引擎（nuclei/dirsearch/sqlmap/ffuf）使用。

    容器引擎没法自己登录 —— sqlmap 有 --forms 但行为不可控，
    nuclei 根本没有登录能力。所以统一在编排层登录一次，
    把 Cookie 塞进各自命令行（yaml 里的 auth.flag 声明语法）。

    登录逻辑复用内置引擎那一份（web_attacks.auto_login），
    它已经处理了 token 抓取、失败回读校验、难度档位设置这些坑。
    """
    try:
        import httpx
        from urllib.parse import urlparse
        from backend.engines.param_fuzz import auto_login

        pu = urlparse(login_url)
        base = f"{pu.scheme}://{pu.netloc}"

        client = httpx.Client(timeout=20, verify=False, follow_redirects=True)
        try:
            ok = auto_login(client, base, f"{user}:{password}", security)
            if not ok:
                return ""
            return "; ".join(f"{k}={v}" for k, v in client.cookies.items())
        finally:
            client.close()
    except Exception as e:
        logger.warning(f"[auth] 表单登录异常: {e}")
        return ""


# 不起容器、直接在 backend 进程里跑的引擎。
# 这些引擎的逻辑就是几百行 HTTP 请求，单独打镜像启动开销比扫描本身还大。
BUILTIN_ENGINES = {"param-fuzz", "authz-check", "web-attacks", "ssrf-check", "tls-check"}


class EngineResult:
    def __init__(self, engine: str, success: bool, output_path: str = "", error: str = "", job_id: str = ""):
        self.engine = engine
        self.success = success
        self.output_path = output_path
        self.error = error
        self.job_id = job_id


class EngineOrchestrator:
    def __init__(self):
        self.settings = get_settings()
        self.runner_url = os.environ.get("SCAN_RUNNER_URL", "http://scan-runner:9090")
        self.runner_secret = os.environ.get("RUNNER_SECRET", "")
        self._running_jobs: dict[str, str] = {}  # task_id -> job_id

    async def _run_builtin(self, plugin: PluginConfig, params: dict, task_id: str,
                           progress_cb=None) -> EngineResult:
        """在 backend 进程里直接跑内置引擎。

        输出目录跟 Docker 引擎保持一致（<scan_output>/<task_id>/result.json），
        这样后面的解析流程完全不用改。
        """
        import json as _json
        if plugin.name == "authz-check":
            from backend.engines import authz_check as _eng
        elif plugin.name == "web-attacks":
            from backend.engines import web_attacks as _eng
        elif plugin.name == "ssrf-check":
            from backend.engines import ssrf_check as _eng
        elif plugin.name == "tls-check":
            from backend.engines import tls_check as _eng
        else:
            from backend.engines import param_fuzz as _eng

        out_dir = Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/output")) / task_id
        out_dir.mkdir(parents=True, exist_ok=True)

        targets: list[str] = []
        for key in ("targets", "target", "url"):
            v = params.get(key)
            vals = v if isinstance(v, list) else ([v] if v else [])
            for item in vals:
                s = str(item).strip()
                if s and s not in targets:
                    targets.append(s)

        # 认证：从扫描任务透传过来（项目级配置还没做）
        auth = {}
        _raw_auth = params.get("auth_config") or {}
        # 库里可能存的是密文（新写入）或明文 dict（老数据），
        # open_ 两种情况都能处理。
        try:
            from backend.core.credential_cipher import open_ as _open
            ac = _open(_raw_auth, self.settings.secret_key)
        except Exception:
            ac = _raw_auth
        if isinstance(ac, dict):
            if ac.get("cookie"):
                auth["cookie"] = ac["cookie"]
            if ac.get("accounts"):
                auth["accounts"] = ac["accounts"]
            if ac.get("login_url"):
                auth["login_url"] = ac["login_url"]
            if ac.get("security"):
                auth["security"] = ac["security"]
            if ac.get("users"):
                auth["users"] = ac["users"]
            if ac.get("options"):
                auth["options"] = ac["options"]
            lg = ac.get("login")
            if isinstance(lg, dict) and lg.get("user"):
                auth["login"] = {
                    "url": lg.get("url", ""),
                    "user": lg.get("user", ""),
                    "pass": lg.get("pass", ""),
                    "security": lg.get("security", ""),
                }
        # 兼容扁平写法
        if params.get("auth_cookie"):
            auth.setdefault("cookie", params["auth_cookie"])
        if params.get("auth_user") and params.get("auth_pass"):
            auth.setdefault("login", {
                "url": params.get("auth_login_url", ""),
                "user": params["auth_user"],
                "pass": params["auth_pass"],
            })

        try:
            loop = asyncio.get_running_loop()
            # 传进度回调：param-fuzz 在 DVWA 上要跑十几分钟，
            # 不回调的话界面上进度条纹丝不动，客户以为卡死会去重启服务。
            _cb = progress_cb
            results = await loop.run_in_executor(
                None, lambda: _eng.run(targets, auth, str(out_dir / "result.json"), _cb)
            )
            logger.info(f"[{plugin.name}] 内置引擎完成，{len(results)} 条发现 -> {out_dir}")
            return EngineResult(plugin.name, True, output_path=str(out_dir))
        except Exception as e:
            logger.error(f"[{plugin.name}] 内置引擎失败: {e}", exc_info=True)
            return EngineResult(plugin.name, False, error=str(e)[:500])

    async def run_engine(
        self,
        plugin: PluginConfig,
        params: dict,
        proxy_url: str | None = None,
        task_id: str | None = None,
        progress_cb=None,
    ) -> EngineResult:
        task_id = task_id or str(uuid.uuid4())[:8]

        # 内置引擎：不起容器，直接在 backend 进程里跑。
        # param-fuzz 就是几百行 HTTP 请求逻辑，单独打个镜像
        # 启动开销比扫描本身还大。
        if plugin.name in BUILTIN_ENGINES:
            return await self._run_builtin(plugin, params, task_id, progress_cb)

        for key in ("target", "url", "domain"):
            if key in params and params[key]:
                try:
                    params[key] = sanitize_target(str(params[key]))
                except ValueError as e:
                    return EngineResult(plugin.name, False, error=f"输入校验失败: {e}")

        # 收集目标列表：需要目标文件的插件由 runner 在共享卷里生成 targets.txt
        # 去重：同一目标在 targets/target/url 里可能各存一份，
        # 重复写进 targets.txt 会让工具把同一目标扫多遍。
        targets: list[str] = []
        _seen: set[str] = set()
        for _k in ("targets", "target", "url", "domain"):
            _v = params.get(_k)
            _vals = _v if isinstance(_v, list) else ([_v] if _v else [])
            for _item in _vals:
                _s = str(_item).strip()
                if _s and _s not in _seen:
                    _seen.add(_s)
                    targets.append(_s)

        # nuclei 的模板集按协议选：HTTP 目标跑 http 模板，其余（Redis/MySQL
        # 这类裸 TCP 服务）必须跑 network 模板。两者混在一起指定会导致
        # network 模板一条都不执行。
        if plugin.name == "nuclei":
            _first = next((t for t in targets if t), "")
            _is_http = _first.startswith(("http://", "https://"))
            params.setdefault("template_set", "http" if _is_http else "network")

        # ffuf 必须有 FUZZ 标记，否则它启动就报
        # `Keyword FUZZ defined, but not found in headers, method, URL or POST data`
        # 然后拿整个 URL 当唯一请求发一次，扫完 0 条。
        # 用户填目标时不会记得加 /FUZZ（这是工具细节，不该由用户记）。
        if plugin.name == "ffuf":
            _u = str(params.get("url") or "")
            if _u and "FUZZ" not in _u:
                params["url"] = _u.rstrip("/") + "/FUZZ"

        # 需要目标文件的插件：模板里是 {target_file}，runner 会在共享卷里
        # 生成 /scan_output/<job_id>/targets.txt，这里先写成 /output/targets.txt，
        # runner 会把 /output 前缀重写到该 job 的目录。
        if any(inp.name == "target_file" for inp in plugin.inputs):
            params.setdefault("target_file", "/output/targets.txt")

        # 把认证 Cookie 注入容器引擎的命令行。
        # 之前只有内置引擎支持认证，nuclei/dirsearch 等仍是匿名扫描 ——
        # 真实系统里这意味着登录后的功能全扫不到。
        #
        # 更早的问题是：只在 auth_config 里**已经有 cookie** 时才注入。
        # 用户填的是表单登录（url/user/pass），从来没生成过 cookie，
        # 于是永远匿名 —— 每个请求被 302 到 login.php，工具报「无漏洞」。
        # sqlmap 实测就是这个形状：日志里 `got a 302 redirect to login.php`。
        # 现在：有 login 配置就先真登录一次拿 session cookie。
        try:
            from backend.core.credential_cipher import open_ as _open_auth
            _ac = _open_auth(params.get("auth_config") or {}, self.settings.secret_key)
            if isinstance(_ac, dict):
                _cookie = _ac.get("cookie")
                _login = _ac.get("login") or {}
                if not _cookie and _login.get("url") and _login.get("user"):
                    _cookie = _form_login_cookie(
                        _login.get("url"), _login.get("user"), _login.get("pass", ""),
                        _login.get("security"), targets,
                    )
                    if _cookie:
                        logger.info(f"[auth] 表单登录成功，已为容器引擎注入 Cookie（{len(_cookie)} 字节）")
                    else:
                        logger.warning("[auth] 表单登录失败，本轮仍是匿名扫描")
                if _cookie:
                    params["__auth_cookie"] = _cookie
        except Exception as e:
            logger.warning(f"[auth] 注入认证失败: {e}")

        cmd_str = plugin_manager.build_command(plugin, params, proxy_url)

        if plugin.docker_image:
            return await self._run_via_runner(plugin, cmd_str, task_id, targets)
        elif plugin.local_binary:
            return await self._run_local(plugin, cmd_str, task_id)
        else:
            return EngineResult(plugin.name, False, error="No docker image or local binary configured")

    async def _run_via_runner(
        self, plugin: PluginConfig, tool_cmd: str, task_id: str, targets: list[str] | None = None
    ) -> EngineResult:
        """Submit scan job to the isolated scan-runner service via HTTP."""
        cmd_args = shlex.split(tool_cmd)

        try:
            headers = {}
            if self.runner_secret:
                headers["X-Runner-Secret"] = self.runner_secret

            logger.info(f"Dispatching to scan-runner: {plugin.name} task={task_id}")

            async with httpx.AsyncClient(timeout=120) as client:
                resp = await client.post(
                    f"{self.runner_url}/jobs",
                    json={
                        "image": plugin.docker_image,
                        "command": cmd_args,
                        "task_id": task_id,
                        "memory_limit": "1g",
                        "cpu_count": 2,
                        "targets": targets or [],
                    },
                    headers=headers,
                )
                resp.raise_for_status()
                job = resp.json()

            job_id = job["job_id"]
            self._running_jobs[task_id] = job_id

            # Poll for completion
            result = await self._wait_for_job(job_id)
            self._running_jobs.pop(task_id, None)

            if result["status"] == "completed":
                # 成功时不要把 stderr 塞进 error：httpx/nuclei 的 banner 都走 stderr，
                # 传上来会让「成功的任务」在界面上带着一大段红字错误。
                return EngineResult(plugin.name, True, output_path=result.get("output_dir", ""),
                                    job_id=job_id)
            else:
                return EngineResult(plugin.name, False, output_path=result.get("output_dir", ""),
                                    error=result.get("error", "") or result.get("stderr_summary", "Scan failed"), job_id=job_id)

        except httpx.HTTPStatusError as e:
            return EngineResult(plugin.name, False, error=f"Scan runner rejected: {e.response.text[:500]}")
        except httpx.ConnectError:
            return EngineResult(plugin.name, False, error="Scan runner unreachable — is the scan-runner service running?")
        except Exception as e:
            return EngineResult(plugin.name, False, error=str(e))

    async def _wait_for_job(self, job_id: str, timeout: int = 960) -> dict:
        """Poll scan-runner for job completion."""
        headers = {}
        if self.runner_secret:
            headers["X-Runner-Secret"] = self.runner_secret

        elapsed = 0
        interval = 3
        async with httpx.AsyncClient(timeout=15) as client:
            while elapsed < timeout:
                try:
                    resp = await client.get(f"{self.runner_url}/jobs/{job_id}", headers=headers)
                    data = resp.json()
                    if data["status"] in ("completed", "failed", "cancelled"):
                        return data
                except Exception as e:
                    logger.warning(f"Job poll error (will retry): {e}")
                await asyncio.sleep(interval)
                elapsed += interval
                if elapsed > 60:
                    interval = 10

        return {"status": "failed", "error": f"Job timed out after {timeout}s"}

    async def _run_local(
        self, plugin: PluginConfig, tool_cmd: str, task_id: str
    ) -> EngineResult:
        output_dir = Path(self.settings.scan_output_dir) / task_id
        output_dir.mkdir(parents=True, exist_ok=True)
        full_cmd = tool_cmd.replace("/output", str(output_dir))
        args = shlex.split(full_cmd)
        try:
            logger.info(f"Local scan starting: {plugin.name}")
            process = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=3600)
            (output_dir / "stdout.log").write_bytes(stdout)
            (output_dir / "stderr.log").write_bytes(stderr)

            if process.returncode == 0:
                return EngineResult(plugin.name, True, output_path=str(output_dir))
            else:
                return EngineResult(plugin.name, False, output_path=str(output_dir),
                                    error=stderr.decode(errors="replace")[:2000])
        except asyncio.TimeoutError:
            return EngineResult(plugin.name, False, error="Scan timed out (1 hour)")
        except Exception as e:
            return EngineResult(plugin.name, False, error=str(e))

    async def stop_engine(self, task_id: str):
        job_id = self._running_jobs.get(task_id)
        if job_id:
            try:
                headers = {}
                if self.runner_secret:
                    headers["X-Runner-Secret"] = self.runner_secret
                async with httpx.AsyncClient(timeout=10) as client:
                    await client.delete(f"{self.runner_url}/jobs/{job_id}", headers=headers)
            except Exception as e:
                logger.warning(f"Failed to stop engine {task_id}: {e}")
            self._running_jobs.pop(task_id, None)

    async def stop_all(self):
        for task_id in list(self._running_jobs.keys()):
            await self.stop_engine(task_id)


orchestrator = EngineOrchestrator()