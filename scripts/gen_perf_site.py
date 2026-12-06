#!/usr/bin/env python3
"""生成一个大站点用于压测（默认 1000 个页面）。

为什么要这个：只在 DVWA（300 个页面）上跑过，真实客户系统几千个接口，
参数爬取的耗时和内存表现完全是另一个量级。上线前必须知道：
- 1000 页要跑多久
- 内存会不会爆
- 进度条是不是还在动
"""
import argparse
import os
import random
from pathlib import Path

TPL = """<!DOCTYPE html>
<html><head><title>Page {i}</title></head>
<body>
<h1>Page {i}</h1>
<form method="get" action="/page{i}.html">
  <input name="q" value="test">
  <input name="id" value="{i}">
  <input type="submit" value="search">
</form>
<form method="post" action="/page{i}.html">
  <input name="username" value="u">
  <input name="comment" value="c">
  <input type="submit" value="submit">
</form>
<ul>
{links}
</ul>
<footer>RedScope perf test</footer>
</body></html>
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/tmp/perf_site")
    ap.add_argument("--pages", type=int, default=1000)
    args = ap.parse_args()

    root = Path(args.out)
    root.mkdir(parents=True, exist_ok=True)

    for i in range(1, args.pages + 1):
        # 每页链 5 个随机页，形成一个真实的爬虫图（不是一条链）
        targets = random.sample(range(1, args.pages + 1), min(5, args.pages))
        links = "\n".join(f'  <li><a href="/page{t}.html">page {t}</a></li>' for t in targets)
        (root / f"page{i}.html").write_text(
            TPL.format(i=i, links=links), encoding="utf-8")

    print(f"生成 {args.pages} 个页面 -> {root}")


if __name__ == "__main__":
    main()