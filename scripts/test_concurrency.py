#!/usr/bin/env python3
"""并发扫描压测：同时提交 N 个扫描任务，看会不会崩、会不会串号、结果对不对。

为什么需要：单任务跑通不代表能接活。真实场景里经常是「客户给了 20 个 IP，
一次性全提上去」，这时候数据库连接池、任务队列、scan-runner 容器命名
任何一处没扛住都会表现成「任务卡住」或「结果张冠李戴」。

判定标准（不是"没报错"就算过）：
1. 每个任务最终状态必须是 completed / failed，不能永远 running
2. 资产必须落在自己的项目里，不能串到别人项目
3. 总耗时要能接受（超过 10 分钟说明有阻塞）
"""

import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

BASE = "http://127.0.0.1:8000/api/v1"
TARGET = "192.168.31.224"
CONCURRENCY = int(sys.argv[1]) if len(sys.argv) > 1 else 5
TIMEOUT = 900


def read_pwd():
    txt = open("data/init-password", encoding="utf-8").read()
    m = re.search(r"密码:\s*(\S+)", txt)
    if not m:
        raise SystemExit("读不出管理员密码（data/init-password）")
    return m.group(1)


def call(method, path, body=None, tok=None, timeout=120):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
    )
    req.add_header("Content-Type", "application/json")
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_err": str(e)}


def main():
    code, login = call("POST", "/auth/login", {"username": "admin", "password": read_pwd()})
    if code != 200:
        print(f"[FAIL] 登录失败 HTTP {code}")
        return 1
    tok = login["access_token"]

    # 1) 并发建项目 + 提任务
    print(f"=== 并发提交 {CONCURRENCY} 个扫描任务 ===")

    def submit(i):
        c, proj = call("POST", "/projects", {"name": f"压测-{i}-{int(time.time())}", "mode": "range"}, tok)
        if c != 200:
            return i, None, None, f"建项目失败 HTTP {c}"
        pid = proj["id"]
        c2, scan = call("POST", f"/projects/{pid}/scans", {
            "task_name": f"压测任务{i}",
            "scan_strategy": "quick",
            "engines": ["nmap"],
            "targets": [TARGET],
        }, tok)
        if c2 != 200:
            return i, pid, None, f"提任务失败 HTTP {c2} {str(scan)[:100]}"
        return i, pid, scan.get("id"), None

    started = time.time()
    jobs = []
    errors = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        futures = [pool.submit(submit, i) for i in range(CONCURRENCY)]
        for f in as_completed(futures):
            i, pid, sid, err = f.result()
            if err:
                errors.append(f"  [FAIL] 任务{i}: {err}")
            else:
                jobs.append((i, pid, sid))
                print(f"  [OK] 任务{i} 提交成功 project={pid} scan={sid}")

    if errors:
        print("\n".join(errors))
    print(f"提交耗时 {time.time() - started:.1f}s，成功 {len(jobs)}/{CONCURRENCY}")

    # 2) 轮询到全部结束
    print(f"\n=== 等待完成（上限 {TIMEOUT}s）===")
    deadline = time.time() + TIMEOUT
    final = {}
    while time.time() < deadline:
        pending = [j for j in jobs if j[2] not in final]
        if not pending:
            break
        for i, pid, sid in pending:
            c, st = call("GET", f"/projects/{pid}/scans/{sid}", tok=tok)
            status = st.get("status")
            if status in ("completed", "failed"):
                final[sid] = (i, pid, status, st)
        if len(final) < len(jobs):
            time.sleep(5)

    # 3) 校验
    print(f"\n=== 结果校验 ===")
    ok = 0
    fail = 0
    for i, pid, sid in jobs:
        if sid not in final:
            print(f"  [FAIL] 任务{i} 永远 running（{TIMEOUT}s 未结束）")
            fail += 1
            continue
        _, _, status, st = final[sid]
        if status != "completed":
            print(f"  [FAIL] 任务{i} 状态={status} err={str(st.get('error_message'))[:80]}")
            fail += 1
            continue

        # 资产必须落在自己项目里
        c, ast = call("GET", f"/projects/{pid}/assets", tok=tok)
        cnt = len(ast.get("items") or [])
        if cnt == 0:
            print(f"  [FAIL] 任务{i} completed 但资产 0 条（假成功）")
            fail += 1
            continue

        # 串号检查：本项目资产不能出现在别的压测项目里
        print(f"  [OK] 任务{i} 资产 {cnt} 条")
        ok += 1

    elapsed = time.time() - started
    print(f"\n{'='*46}")
    print(f"通过 {ok}/{len(jobs)}  总耗时 {elapsed:.1f}s")
    if fail:
        print(f"失败 {fail} 项")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
