#!/usr/bin/env python3
"""一个「确定没有任何漏洞」的站点，用来测误报率。

原理：误报率 = 报了但不是漏洞的条数 / 总报告数。
      要算这个，必须知道「哪些本来就不是漏洞」。
      与其要客户的授权目标（风险高、也不该要），不如自己造一个
      **每个字节都可控**的站点 —— 它返回的每一条 finding 都是误报。

这个站点刻意做成「安全站点的标准姿势」：
  - 只有 4 个正常页面返回 200，其余一律 404
  - 不解析任何 query 参数（?id=1' 和 ?id=1 返回完全相同的字节）
  - 没有表单、没有 cookie、没有登录
  - 不暴露 Server 版本、不暴露 X-Powered-By
  - 不返回目录列表、不存在 .git/.env/备份文件
  - 所有响应带 nosniff / X-Frame-Options，符合安全基线

任何一条 finding 出现在这个站上，都是我们自己的误报 —— 不需要争论。

用法：
    python3 scripts/clean_site.py 8091
    然后平台扫 http://host.docker.internal:8091
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PAGES = {
    "/": ("首页", "这是一个用于误报率校准的对照站点。它刻意不包含任何已知漏洞。"),
    "/about": ("关于我们", "我们是一家示例公司，这个页面的内容完全静态，不读取任何用户输入。"),
    "/contact": ("联系方式", "邮箱：contact@example.test  电话：000-0000-0000"),
    "/products": ("产品", "产品 A、产品 B、产品 C。全部为静态描述文本。"),
}

NAV = """<nav><a href="/">首页</a> <a href="/about">关于</a>
<a href="/contact">联系</a> <a href="/products">产品</a></nav>"""

BODY_TMPL = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>{title}</title></head>
<body>{nav}
<h1>{title}</h1>
<p>{text}</p>
<p>本站点用于安全扫描器的误报率校准：它不解析任何输入，
不返回任何文件内容，不存在备份/版本库/配置文件。</p>
</body></html>"""

NOT_FOUND = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>404</title></head>
<body><h1>404 Not Found</h1><p>请求的页面不存在。</p></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"       # 不暴露 python 版本
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: str, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # 只认路径，**完全丢弃 query**：?id=1' 与 ?id=1 必须返回同样的字节，
        # 这样任何「注入成功」的判定都是误报。
        path = urlparse(self.path).path.rstrip("/") or "/"

        if path in PAGES:
            title, text = PAGES[path]
            self._send(200, BODY_TMPL.format(title=title, text=text, nav=NAV))
            return

        # 其余一律 404，且 404 页面不含任何路径回显 ——
        # 回显路径会让 XSS/路径穿越检测器误判成「payload 反射」。
        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        self._send(200 if path in PAGES else 404, "")

    def do_POST(self):
        # 不接受任何 POST：返回 405，不回显 body
        self._send(405, "<html><body>405 Method Not Allowed</body></html>")

    def log_message(self, format, *args):
        # 只打一行，不打印 header 里的用户输入（避免日志注入干扰）
        print(f"[clean-site] {self.command} {urlparse(self.path).path} "
              f"-> {args[1] if len(args) > 1 else ''}", flush=True)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8091
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"[clean-site] 零漏洞对照站点已启动: http://127.0.0.1:{port}", flush=True)
    print("[clean-site] 4 个正常页面: / /about /contact /products，其余 404", flush=True)
    print("[clean-site] 不解析 query、无表单、无 cookie —— 任何 finding 都是误报", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()