#!/usr/bin/env python3
"""直接调用 web_attacks.run，把内部异常打出来。"""
import json
import logging
import sys

logging.basicConfig(level=logging.DEBUG, format="%(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

from backend.engines import web_attacks as wa

DVWA = "http://host.docker.internal:8082"

auth = {
    "login": {"url": f"{DVWA}/login.php", "user": "admin", "pass": "1", "security": "low"},
    "options": {"csrf": False, "upload": True, "weak_pass": True},
    "users": [
        {"url": f"{DVWA}/login.php", "user": "gordonb", "pass": ""},
        {"url": f"{DVWA}/login.php", "user": "pablo", "pass": ""},
    ],
}

print("=== options 解析 ===")
opts = auth.get("options") or {}
print("  csrf =", opts.get("csrf", True))
print("  upload =", opts.get("upload", False))
print("  weak_pass =", opts.get("weak_pass", False))

print("\n=== 跑引擎 ===")
res = wa.run([DVWA], auth, "/tmp/wa_out.json")
print(f"\n结果 {len(res)} 条:")
for r in res:
    print(f"  [{r.get('severity')}] {r.get('vuln_type')} :: {r.get('title')}")
    print(f"      {json.dumps(r.get('evidence'), ensure_ascii=False)[:150]}")
    print(f"      reason: {r.get('confidence_reason')}")
