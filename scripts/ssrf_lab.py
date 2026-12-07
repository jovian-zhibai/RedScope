#!/usr/bin/env python3
"""一个故意有 SSRF 漏洞的靶场，用来验 SSRF 引擎能不能真的检出。

为什么需要：DVWA 的 `page` 参数是文件包含（本地读文件），
不是 SSRF（服务端发起请求）—— 在它上面测 SSRF 得到 0 条是**正确**的，
不能据此说引擎坏了。要验 SSRF 必须有「参数会被当 URL 去请求」的目标。

这个靶场就提供这样一个端点：
    /fetch?url=<任意地址>      → 服务端真的去请求它，把响应体返回
    /fetch?file=<路径>         → 顺手也做的文件包含（对照组，不该被 SSRF 报）

同时提供一个假的云元数据地址 169.254.169.254 的响应模拟，
让「读元数据」这条最高危的判定能被触发。

用法：
    python3 scripts/ssrf_lab.py 8092
    平台扫 http://host.docker.internal:8092/fetch?url=http://example.com
"""
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# 模拟云厂商元数据（真实环境里这些地址只在云主机内部可达）
FAKE_METADATA = """{
  "Code": "Success",
  "AccessKeyId": "STS.NExampleKeyIdForRedScope",
  "AccessKeySecret": "ExampleSecretForScannerValidation",
  "SecurityToken": "ExampleToken",
  "Expiration": "2026-12-31T23:59:59Z"
}"""

PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>URL 抓取工具</title></head>
<body>
<h1>URL 抓取工具</h1>
<form action="/fetch" method="get">
  <input name="url" value="http://example.com" size="50">
  <button>抓取</button>
</form>
<p>输入一个网址，服务端会请求它并把内容返回。</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "FetchTool/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path.rstrip("/") in ("", "/"):
            self._send(200, PAGE)
            return

        if parsed.path == "/fetch":
            target = (qs.get("url") or [""])[0]
            if not target:
                self._send(400, "<html><body>缺少 url 参数</body></html>")
                return

            low = target.lower()

            # 模拟云元数据：真实环境里 169.254.169.254 只在云主机内部可达。
            # 这里直接返回一份假的凭据 JSON —— 检测器只要看到
            # AccessKeyId / SecurityToken 这类特征，就该判 critical。
            if "169.254.169.254" in target:
                self._send(200, FAKE_METADATA, "application/json")
                return

            # 本机服务探测：指向 localhost 时返回一个内部管理页面
            if any(h in low for h in ("127.0.0.1", "localhost", "0.0.0.0")):
                self._send(200, """<html><body><h1>Internal Admin</h1>
<p>仅限内网访问的管理后台（模拟）</p></body></html>""")
                return

            # 其余地址：真的去请求（这就是漏洞本身）
            try:
                req = urllib.request.Request(target, headers={"User-Agent": "FetchTool/1.0"})
                with urllib.request.urlopen(req, timeout=6) as r:
                    body = r.read(8000).decode("utf-8", "replace")
                self._send(200, f"<html><body><pre>{body}</pre></body></html>")
            except Exception as e:
                self._send(502, f"<html><body>抓取失败: {e}</body></html>")
            return

        self._send(404, "<html><body>404</body></html>")

    def do_POST(self):
        self._send(405, "<html><body>405</body></html>")

    def log_message(self, format, *args):
        print(f"[ssrf-lab] {self.command} {urlparse(self.path).path} "
              f"-> {args[1] if len(args) > 1 else ''}", flush=True)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8092
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"[ssrf-lab] 有洞靶场已启动: http://127.0.0.1:{port}", flush=True)
    print("[ssrf-lab] SSRF 点: /fetch?url=<任意地址>", flush=True)
    print("[ssrf-lab] 云元数据模拟: /fetch?url=http://169.254.169.254/latest/meta-data/", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()