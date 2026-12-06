"""Scan Runner: isolated service that executes scan containers.
This is the ONLY component with Docker daemon access.
Backend communicates with it via HTTP API — never touches Docker directly."""

import asyncio
import json
import os
import shlex
import uuid
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="RedScope Scan Runner", version="1.0.0")


@app.on_event("startup")
async def _startup():
    _load_jobs()
    _reconcile_jobs()

SCAN_OUTPUT_BASE = os.environ.get("SCAN_OUTPUT_DIR", "/app/output")


def _detect_volume(dest: str, env_key: str, fallback: str) -> str:
    """从自己的挂载里找出某个挂载点对应的真实卷名。

    卷名带 compose 项目名前缀（rs_ / redscope_ / 客户自定义），写死必炸。
    炸的表现是：子容器挂了一个**同名但空**的卷，找不到输入文件，
    工具报 "No input provided: no files found" 退出 1，平台记成
    success=False 且 error 为空 —— 界面上就是「扫描完成，0 资产」。

    nuclei 碰巧不受影响（它用 -u 直接给目标，不读文件），
    httpx/dirsearch 这类用 -l 读 targets.txt 的才会全灭。
    """
    override = os.environ.get(env_key, "")
    if override:
        return override
    try:
        import socket
        import docker as _docker
        client = _docker.from_env(timeout=10)
        me = client.containers.get(socket.gethostname())
        for m in me.attrs.get("Mounts", []):
            if m.get("Destination") == dest and m.get("Type") == "volume":
                return m["Name"]
    except Exception:
        pass
    return fallback


# 延迟探测：不在 import 时算死。scan-runner 可能比 docker daemon 起得早，
# 或者 GID 没配对时连不上 daemon —— 那一刻探测失败就会把错误的默认卷名
# 缓存一整个进程生命周期，之后 docker 恢复了也还是错的。
_volumes_cache: dict[str, str] = {}


def _get_volume(dest: str, env_key: str, fallback: str) -> str:
    if dest not in _volumes_cache:
        _volumes_cache[dest] = _detect_volume(dest, env_key, fallback)
    return _volumes_cache[dest]


SCAN_OUTPUT_VOLUME_ENV = os.environ.get("SCAN_OUTPUT_VOLUME", "")
ALLOWED_IMAGES_PREFIX = os.environ.get("ALLOWED_IMAGES", "").split(",") if os.environ.get("ALLOWED_IMAGES") else []
RUNNER_SECRET = os.environ.get("RUNNER_SECRET", "")
MAX_CONCURRENT_JOBS = int(os.environ.get("MAX_CONCURRENT_JOBS", "10"))


def SCAN_OUTPUT_VOLUME() -> str:  # noqa: N802 - 兼容原有调用点
    return _get_volume(SCAN_OUTPUT_BASE, "SCAN_OUTPUT_VOLUME", "redscope_scan_output")


def NUCLEI_TEMPLATES_VOL() -> str:  # noqa: N802
    return _get_volume("/root/nuclei-templates", "NUCLEI_TEMPLATES_VOL", "redscope_nuclei_templates")

# job 状态原来只在内存里：scan-runner 一重启（compose recreate、docker
# restart、甚至健康检查失败后的自动重启），进行中的任务就永久卡在 running，
# 而扫描容器还在后台跑，没人认领。落盘到共享卷，重启即可恢复。
JOBS_FILE = Path(os.environ.get("JOBS_FILE", "/app/output/.jobs.json"))
jobs: dict[str, dict] = {}
_JOBS_TERMINAL = ("completed", "failed", "cancelled")


def _load_jobs() -> None:
    if not JOBS_FILE.exists():
        return
    try:
        data = json.loads(JOBS_FILE.read_text(encoding="utf-8"))
        jobs.update(data if isinstance(data, dict) else {})
    except Exception as e:
        print(f"[JOBS] load failed: {e}", flush=True)


def _save_jobs() -> None:
    try:
        JOBS_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = JOBS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(jobs, ensure_ascii=False), encoding="utf-8")
        tmp.replace(JOBS_FILE)
    except Exception as e:
        print(f"[JOBS] save failed: {e}", flush=True)


def _reconcile_jobs() -> None:
    """启动时把「重启前还在 running、但容器已经没了」的 job 标成 failed，
    不让它们继续伪装成运行中。"""
    import docker as _docker

    try:
        client = _docker.from_env(timeout=10)
    except Exception as e:
        print(f"[JOBS] reconcile skipped, docker unavailable: {e}", flush=True)
        return
    changed = False
    for job_id, job in jobs.items():
        if job.get("status") not in ("running", "pending"):
            continue
        cid = job.get("container_id")
        c = None
        if cid:
            try:
                c = client.containers.get(cid)
            except Exception:
                c = None

        if c is not None and c.status == "exited":
            # 容器已经跑完了，但重启把等它的线程杀掉了 —— 直接按退出码结算，
            # 不能因为「容器还在」就当成任务还活着。
            exit_code = (c.attrs.get("State") or {}).get("ExitCode", -1)
            job["status"] = "completed" if exit_code == 0 else "failed"
            job["exit_code"] = exit_code
            if exit_code != 0:
                job["error"] = f"runner 重启期间任务结束，退出码 {exit_code}"
            job["finished_at"] = datetime.now().isoformat()
            changed = True
            print(f"[JOBS] reconciled {job_id} -> {job['status']} (exited {exit_code})", flush=True)
            continue

        if c is not None and c.status in ("running", "created"):
            # 容器还在跑，但重启后没有线程继续 wait 它，永远不会有人结算。
            # 标 failed 并提示重跑，比留着「运行中」诚实。
            job["status"] = "failed"
            job["error"] = "runner 重启，任务跟踪中断（容器仍可能在后台运行，请确认后重跑）"
            job["finished_at"] = datetime.now().isoformat()
            changed = True
            print(f"[JOBS] reconciled {job_id} -> failed (container alive, orphaned)", flush=True)
            continue

        # 容器已经不在了
        job["status"] = "failed"
        job["error"] = "runner 重启导致任务中断（扫描容器已不在）"
        job["finished_at"] = datetime.now().isoformat()
        changed = True
        print(f"[JOBS] reconciled {job_id} -> failed (container missing)", flush=True)
    if changed:
        _save_jobs()
_job_semaphore = asyncio.Semaphore(MAX_CONCURRENT_JOBS)


class JobRequest(BaseModel):
    image: str
    command: list[str]
    task_id: str = ""
    memory_limit: str = "1g"
    cpu_count: int = 2
    # 有些工具（httpx/subfinder）只接受「文件列表」而不是单个目标，
    # 插件模板里写成 -l {target_file}。文件由 runner 在共享卷里生成，
    # 容器内路径统一是 /scan_output/{job_id}/targets.txt。
    targets: list[str] = []


class JobResponse(BaseModel):
    job_id: str
    status: str
    output_dir: str = ""
    error: str = ""
    exit_code: int = -1
    stderr_summary: str = ""


def _verify_secret(request):
    if RUNNER_SECRET:
        auth = request.headers.get("X-Runner-Secret", "")
        if auth != RUNNER_SECRET:
            raise HTTPException(403, "Invalid runner secret")


def _validate_image(image: str):
    """Only allow pre-approved images — exact repo match, any tag."""
    if not ALLOWED_IMAGES_PREFIX:
        return
    # Extract repo (before :tag)
    repo = image.split(":")[0] if ":" in image else image
    if repo not in ALLOWED_IMAGES_PREFIX:
        raise HTTPException(400, f"Image '{image}' not in allowed list. Allowed repos: {ALLOWED_IMAGES_PREFIX}")


@app.post("/jobs", response_model=JobResponse)
async def create_job(req: JobRequest, request: Request):
    import docker

    _verify_secret(request)
    _validate_image(req.image)

    # Check concurrent job limit
    active = sum(1 for j in jobs.values() if j["status"] == "running")
    if active >= MAX_CONCURRENT_JOBS:
        raise HTTPException(429, f"并发扫描数已达上限({MAX_CONCURRENT_JOBS})，请等待现有任务完成")

    job_id = req.task_id or str(uuid.uuid4())[:12]
    output_dir = Path(SCAN_OUTPUT_BASE) / job_id
    output_dir.mkdir(parents=True, exist_ok=True)

    # 工具要的目标列表文件（httpx -l / subfinder -dL 等）
    if req.targets:
        try:
            (output_dir / "targets.txt").write_text(
                "\n".join(t.strip() for t in req.targets if t and t.strip()),
                encoding="utf-8",
            )
            print(f"[SCAN] wrote {len(req.targets)} targets for {job_id}", flush=True)
        except Exception as e:
            print(f"[SCAN] targets write failed: {e}", flush=True)

    jobs[job_id] = {"status": "running", "started_at": datetime.now().isoformat(), "container_id": None}
    _save_jobs()

    async def run():
        async with _job_semaphore:
            try:
                client = docker.from_env(timeout=120)
                container_name = f"rs_scan_{job_id}"

                volumes = {SCAN_OUTPUT_VOLUME(): {"bind": "/scan_output", "mode": "rw"}}

                # 字典目录：ffuf / dirsearch 这类需要字典的引擎靠它。
                # 镜像里不带字典（Parrot 的 ffuf 镜像一个 wordlist 都没有），
                # 不挂的话 ffuf 启动就报 Wordlist not found，扫完 0 条。
                _wl_host = os.environ.get("WORDLISTS_HOST_PATH", "")
                # 注意：这里**不能**用 Path(_wl_host).is_dir() 判断 ——
                # 那是宿主路径，在 scan-runner 容器内根本不存在，判断必然 False，
                # 结果就是字典一个都没挂上（ffuf 报 stat /wordlists/common.txt: no such file）。
                # 子容器由宿主 docker 创建，路径要在宿主侧解析，这里只做非空判断。
                if _wl_host:
                    volumes[_wl_host] = {"bind": "/wordlists", "mode": "ro"}
                    # 用 print 不用 logger：这个模块没有 logger，
                    # 上一版在这里写 logger.info 直接 NameError，
                    # 每引擎都返回 "name 'logger' is not defined"，
                    # 扫描一秒失败、没有任何输出文件。runner 全程用 print。
                    print(f"[wordlists] 挂载 {_wl_host} -> /wordlists", flush=True)

                # Rewrite output paths in command: /output -> /scan_output/{job_id}
                scan_subdir = f"/scan_output/{job_id}"
                req.command = [arg.replace("/output", scan_subdir) for arg in req.command]

                # Pre-create subdirectory in shared volume with open permissions
                try:
                    client.containers.run(
                        image="alpine",
                        command=["sh", "-c", f"mkdir -p {scan_subdir} && chmod 777 {scan_subdir}"],
                        volumes={SCAN_OUTPUT_VOLUME(): {"bind": "/scan_output", "mode": "rw"}},
                        remove=True,
                    )
                except Exception:
                    pass

                is_nuclei = "nuclei" in req.image.lower()
                if is_nuclei:
                    try:
                        client.volumes.get(NUCLEI_TEMPLATES_VOL())
                    except docker.errors.NotFound:
                        client.volumes.create(NUCLEI_TEMPLATES_VOL())
                    volumes[NUCLEI_TEMPLATES_VOL()] = {"bind": "/root/nuclei-templates", "mode": "rw"}

                    if req.command and "-t" not in req.command:
                        req.command.extend(["-t", "/root/nuclei-templates"])

                # Strip duplicate command name if image has entrypoint.
                # 不 strip 的话 `docker run nmap:7.95 nmap -sS ...` 会让 nmap 把
                # "nmap" 当成目标主机（Failed to resolve "nmap"）。
                #
                # strip 失败必须让 job 失败：拿不到镜像的 entrypoint 说明镜像
                # 本身有问题（未拉取 / layer 损坏）。此时继续跑，命令会变成
                # `nuclei nuclei -u http://target` —— 工具把重复的命令名当成目标，
                # 扫了个不存在的主机，exit 0 + 0 结果，上层看到"扫描完成、无漏洞"。
                # 这种假阴性比报错危险得多：用户会以为目标真的干净。
                try:
                    img = client.images.get(req.image)
                    entrypoint = img.attrs.get("Config", {}).get("Entrypoint") or []
                    print(f"[SCAN] entrypoint={entrypoint!r} cmd_before={req.command!r}", flush=True)
                    if entrypoint and req.command:
                        ep_bin = Path(entrypoint[0]).name
                        if req.command[0] == ep_bin:
                            req.command = req.command[1:]
                            print(f"[SCAN] stripped -> {req.command!r}", flush=True)
                        else:
                            print(f"[SCAN] NOT stripped: {req.command[0]!r} != {ep_bin!r}", flush=True)
                    else:
                        print(f"[SCAN] skip strip: entrypoint={entrypoint!r} cmd={bool(req.command)}", flush=True)
                except Exception as e:
                    raise RuntimeError(
                        f"引擎镜像不可用（{req.image}）：{type(e).__name__}: {e}。"
                        f"镜像未拉取或已损坏，请先执行 docker pull {req.image}"
                    ) from e

                print(f"[SCAN] image={req.image} command={req.command}", flush=True)

                container = client.containers.run(
                    image=req.image,
                    command=req.command,
                    name=container_name,
                    detach=True,
                    network_mode="host",
                    mem_limit=req.memory_limit,
                    cpu_count=req.cpu_count,
                    read_only=not is_nuclei,
                    cap_drop=["ALL"],
                    # nmap -sS / fscan 要发原始包，没有 NET_RAW 会静默卡住（不报错、无输出）
                    cap_add=["NET_RAW"],
                    # 只盖 /root 下的可写点：/home 不能盖，dirsearch 这类镜像
                    # 把工具本体放在 /home/dirsearch/，盖掉后脚本就"消失"了
                    # （报错 python3: can't open file '/home/dirsearch/dirsearch.py'）。
                    tmpfs={"/tmp": "", "/root/.config": "", "/root/.local": ""},
                    volumes=volumes,
                    auto_remove=False,
                )

                jobs[job_id]["container_id"] = container.id
                _save_jobs()

                loop = asyncio.get_event_loop()
                # 默认 15 分钟。之前是 3600：卡死的任务会挂一小时，
                # 前端只看到「运行中」，没人知道它已经死了。
                job_timeout = int(os.environ.get("SCAN_JOB_TIMEOUT", "900"))
                try:
                    result = await loop.run_in_executor(None, lambda: container.wait(timeout=job_timeout))
                    exit_code = result.get("StatusCode", -1)
                    timed_out = False
                except Exception as wait_err:
                    print(f"[SCAN] job {job_id} timeout/error after {job_timeout}s: {wait_err}", flush=True)
                    try:
                        container.kill()
                    except Exception:
                        pass
                    exit_code = -1
                    timed_out = True

                # 读日志失败不能让整个 job 失败：容器可能被外部 rm、
                # 或被 auto_remove 清掉，但扫描产物（result.xml）已经落在共享卷里。
                try:
                    stdout = container.logs(stdout=True, stderr=False)
                    stderr = container.logs(stdout=False, stderr=True)
                    (output_dir / "stdout.log").write_bytes(stdout)
                    (output_dir / "stderr.log").write_bytes(stderr)
                except Exception as log_err:
                    stdout, stderr = b"", f"[日志读取失败: {log_err}]".encode()
                    print(f"[SCAN] logs unavailable for {job_id}: {log_err}", flush=True)

                try:
                    container.remove(force=True)
                except Exception as rm_err:
                    print(f"[SCAN] container already gone for {job_id}: {rm_err}", flush=True)

                err_text = stderr.decode(errors="replace")[:2000]
                if timed_out and not err_text:
                    err_text = f"扫描超时（{job_timeout}s），已强制终止"
                jobs[job_id].update({
                    "status": "completed" if exit_code == 0 else "failed",
                    "exit_code": exit_code,
                    "output_dir": str(output_dir),
                    "error": err_text if exit_code != 0 else "",
                    "stderr_summary": err_text,
                    "timed_out": timed_out,
                    "finished_at": datetime.now().isoformat(),
                })
                _save_jobs()

            except Exception as e:
                jobs[job_id].update({"status": "failed", "error": str(e), "finished_at": datetime.now().isoformat()})
                _save_jobs()
                try:
                    client = docker.from_env()
                    client.containers.get(f"rs_scan_{job_id}").remove(force=True)
                except Exception:
                    pass

    asyncio.create_task(run())
    return JobResponse(job_id=job_id, status="running", output_dir=str(output_dir))


@app.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(job_id: str, request: Request):
    _verify_secret(request)
    job = jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    return JobResponse(
        job_id=job_id,
        status=job["status"],
        output_dir=job.get("output_dir", ""),
        error=job.get("error", ""),
        exit_code=job.get("exit_code", -1),
        stderr_summary=job.get("stderr_summary", ""),
    )


@app.delete("/jobs/{job_id}")
async def cancel_job(job_id: str, request: Request):
    import docker
    _verify_secret(request)
    job = jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Job not found")

    container_id = job.get("container_id")
    if container_id:
        try:
            client = docker.from_env()
            container = client.containers.get(container_id)
            container.stop(timeout=10)
            container.remove(force=True)
        except Exception:
            pass

    jobs[job_id]["status"] = "cancelled"
    _save_jobs()
    return {"status": "cancelled"}


@app.get("/health")
async def health():
    """健康检查必须反映「能不能干活」，不能只反映「进程还活着」。

    docker 连不上时返回 503：scan-runner 的全部价值就是起扫描容器，
    daemon 不可用等于功能全废，但以前这里返回 200 + status=ok，
    任何监控和 compose healthcheck 都发现不了。
    """
    import docker
    from fastapi.responses import JSONResponse

    try:
        client = docker.from_env(timeout=10)
        version = client.version().get("Version", "")
        return {"status": "ok", "docker": "connected", "docker_version": version}
    except Exception as e:
        return JSONResponse(
            status_code=503,
            content={
                "status": "degraded",
                "docker": "error",
                "detail": f"{type(e).__name__}: {e}"[:300],
                "hint": "容器可能缺少 docker.sock 的组权限（group_add: 0）或 daemon 未启动",
            },
        )


# ─── 靶场（Labs）─────────────────────────────────────────────
# 靶场容器由这里起，因为只有 scan-runner 持有 docker.sock。
# backend 侧只做代理，不碰 docker。

from labs import LABS, get_lab, list_labs, start_lab, stop_lab, lab_status


def _verify_secret(request: Request):
    """与 /jobs 一致的鉴权。"""
    if RUNNER_SECRET and request.headers.get("X-Runner-Secret") != RUNNER_SECRET:
        raise HTTPException(403, "Invalid runner secret")


@app.get("/labs")
async def labs_list(request: Request):
    _verify_secret(request)
    import docker as _d

    client = _d.from_env(timeout=10)
    out = []
    for lab in list_labs():
        st = lab_status(client, lab["name"])
        out.append({**lab, "state": st["state"]})
    return {"items": out}


@app.post("/labs/{lab_name}/up")
async def labs_up(lab_name: str, request: Request):
    _verify_secret(request)
    import docker as _d

    if not get_lab(lab_name):
        raise HTTPException(404, f"未知靶场: {lab_name}")
    client = _d.from_env(timeout=30)
    try:
        return start_lab(client, lab_name)
    except Exception as e:
        raise HTTPException(500, f"启动靶场失败: {e}")


@app.post("/labs/{lab_name}/down")
async def labs_down(lab_name: str, request: Request):
    _verify_secret(request)
    import docker as _d

    if not get_lab(lab_name):
        raise HTTPException(404, f"未知靶场: {lab_name}")
    client = _d.from_env(timeout=30)
    try:
        return stop_lab(client, lab_name)
    except Exception as e:
        raise HTTPException(500, f"停止靶场失败: {e}")


@app.get("/labs/{lab_name}")
async def labs_detail(lab_name: str, request: Request):
    _verify_secret(request)
    import docker as _d

    lab = get_lab(lab_name)
    if not lab:
        raise HTTPException(404, f"未知靶场: {lab_name}")
    client = _d.from_env(timeout=10)
    return {**lab.to_dict(), **lab_status(client, lab_name)}
