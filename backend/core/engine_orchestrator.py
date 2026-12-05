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

    async def run_engine(
        self,
        plugin: PluginConfig,
        params: dict,
        proxy_url: str | None = None,
        task_id: str | None = None,
    ) -> EngineResult:
        task_id = task_id or str(uuid.uuid4())[:8]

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

        # 需要目标文件的插件：模板里是 {target_file}，runner 会在共享卷里
        # 生成 /scan_output/<job_id>/targets.txt，这里先写成 /output/targets.txt，
        # runner 会把 /output 前缀重写到该 job 的目录。
        if any(inp.name == "target_file" for inp in plugin.inputs):
            params.setdefault("target_file", "/output/targets.txt")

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
