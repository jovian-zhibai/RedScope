#!/usr/bin/env python3
"""大站点性能压测：1000 页站点跑 param-fuzz，记录耗时/进度/内存。"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"
TARGET = "http://host.docker.internal:8090"


def call(m, p, b=None, tok=None, t=3600):
    r = urllib.request.Request(BASE + p, data=json.dumps(b).encode() if b is not None else None, method=m)
    r.add_header("Content-Type", "application/json")
    if tok:
        r.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(r, timeout=t) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return {"_code": e.code}
    except Exception as e:
        return {"_err": str(e)}


def mem_sampler(stop, out):
    while not stop.is_set():
        try:
            r = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}",
                 "redscope-backend-1"],
                capture_output=True, text=True, timeout=15)
            out.append((time.time(), r.stdout.strip()))
        except Exception:
            pass
        stop.wait(10)


def main():
    pw = os.environ.get("ADMIN_PWD", "")
    tok = call("POST", "/auth/login", {"username": "admin", "password": pw}).get("access_token")
    if not tok:
        print("登录失败")
        return 1

    stamp = int(time.time())
    proj = call("POST", "/projects", {"name": f"性能压测-standard {stamp}", "mode": "range",
                                      "scan_intensity": "standard"}, tok)
    pid = proj.get("id")
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "host.docker.internal"}, tok)
    call("POST", f"/projects/{pid}/scope",
         {"rule_type": "include", "target_type": "ip", "target_value": "127.0.0.1"}, tok)

    sc = call("POST", f"/projects/{pid}/scans", {
        "task_name": f"压测-1000页 {stamp}", "scan_strategy": "quick",
        "engines": ["param-fuzz"], "targets": [TARGET],
    }, tok)
    sid = sc.get("id")
    print(f"项目 {pid} 任务 {sid}  target={TARGET} (1000 页)")

    stop = threading.Event()
    mems = []
    th = threading.Thread(target=mem_sampler, args=(stop, mems), daemon=True)
    th.start()

    t0 = time.time()
    seen = []
    for i in range(360):
        time.sleep(5)
        st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
        p = st.get("progress")
        s = st.get("status")
        if not seen or seen[-1] != p:
            seen.append(p)
            print(f"  {int(time.time()-t0):4d}s  progress={p}  status={s}")
        if s in ("completed", "failed"):
            break
    elapsed = time.time() - t0
    stop.set()

    fs = call("GET", f"/projects/{pid}/findings?limit=200", tok=tok)
    raw = fs.get("items") if isinstance(fs, dict) else []
    items = [x for x in (raw or []) if isinstance(x, dict)]

    print(f"\n=== 结果 ===")
    print(f"  耗时: {elapsed:.0f} 秒")
    print(f"  漏洞: {len(items)} 条")
    print(f"  进度采样: {seen}")
    if mems:
        nums = []
        for _, m in mems:
            try:
                nums.append(float(m.split("/")[0].strip().replace("MiB", "").replace("GiB", "").strip()))
            except Exception:
                pass
        if nums:
            print(f"  backend 内存: 峰值 {max(nums):.0f} MiB / 起始 {nums[0]:.0f} MiB")
    print(f"\n项目 {pid} / 任务 {sid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())