"""Built-in parsers: convert raw tool output to standardized findings."""

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET

logger = logging.getLogger("parsers")


def _safe_parse_xml(file_path: str):
    tree = ET.parse(file_path)
    return tree

def _safe_fromstring(xml_text: str):
    return ET.fromstring(xml_text)


def parse_output(engine_name: str, output_format: str, output_dir: str, output_path: str) -> list[dict]:
    parsers = {
        "nmap": parse_nmap,
        "nuclei": parse_nuclei,
        "subfinder": parse_subfinder,
        "httpx": parse_httpx,
        "sqlmap": parse_sqlmap,
        "dirsearch": parse_dirsearch,
        "afrog": parse_afrog,
        "fscan": parse_fscan,
        "whatweb": parse_whatweb,
        "wafw00f": parse_wafw00f,
        "param-fuzz": parse_param_fuzz,
        "ssrf-check": parse_generic_builtin,
        "tls-check": parse_generic_builtin,
        "authz-check": parse_param_fuzz,
        "web-attacks": parse_param_fuzz,
        # ffuf 之前没注册解析器 —— 引擎跑通了、result.json 也有内容，
        # 但 parse_generic 兜底返回 []，最后是「已完成 + 0 条」。
        "ffuf": parse_ffuf,
    }
    parser = parsers.get(engine_name)
    if not parser:
        return parse_generic(output_dir, output_path, output_format)

    full_path = str(Path(output_dir) / Path(output_path).name) if not Path(output_path).is_absolute() else output_path.replace("/output", output_dir)

    p = Path(full_path)
    if not p.exists():
        # nuclei 只在部分版本/参数组合下把 -jsonl 写进 -o 指定的文件；
        # 多数情况下 JSONL 直接进 stdout。scan-runner 已经把容器 stdout
        # 落成 stdout.log，这里兜底读它 —— 否则会「扫到了洞但报 0 条」。
        fallback = Path(output_dir) / "stdout.log"
        if fallback.exists() and fallback.stat().st_size > 0:
            logger.info(f"[{engine_name}] {full_path} 不存在，回退到 stdout.log")
            return parser(str(fallback), output_dir)

        # 第二层兜底：插件 yaml 的 output.path 写错时会坐到默认的
        # result.txt，而引擎实际写的是 result.json ——
        # 日志里就是「引擎完成 1 条发现」紧接着「Output file not found:
        # .../result.txt」，最后入库 0 条。TLS/SSRF 就是这么丢的。
        # 这里按常见结果文件名挨个试，比直接放弃更可靠。
        for alt_name in ("result.json", "result.jsonl", "result.xml", "results.json"):
            alt = Path(output_dir) / alt_name
            if alt.exists() and alt.stat().st_size > 2:   # >2 排除空 JSON "[]"
                logger.info(f"[{engine_name}] {Path(full_path).name} 不存在，"
                            f"回退到 {alt_name}")
                return _clean_nul(parser(str(alt), output_dir))

        logger.warning(f"[{engine_name}] Output file not found: {full_path}")
        all_files = list(Path(output_dir).rglob("*")) if Path(output_dir).exists() else []
        logger.warning(f"[{engine_name}] Files in output_dir: {[str(f) for f in all_files[:20]]}")
        return []

    logger.info(f"[{engine_name}] Parsing output: {full_path} ({p.stat().st_size} bytes)")
    # 统一出口清洗 NUL：放在这里而不是每个 parser 里各写一遍，
    # 新增引擎时不会再踩同一个坑。
    return _clean_nul(parser(full_path, output_dir))


def _clean_nul(value: Any) -> Any:
    """去掉 NUL 字节（\x00）。

    PostgreSQL 的 text / JSONB 不接受 \x00，插进去会报
    UntranslatableCharacter: unsupported Unicode escape sequence，
    整个事务回滚 —— 一条坏数据能让整批 finding 全丢。

    这是真实踩过的坑：nuclei 抓回来的响应体里可能带二进制内容
    （.DS_Store、压缩包、图片），其中就会出现 \x00。
    """
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {k: _clean_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_nul(v) for v in value]
    return value


def _dedup_hash(*args) -> str:
    return hashlib.md5("|".join(str(a) for a in args).encode()).hexdigest()


def parse_generic_builtin(file_path: str, output_dir: str) -> list[dict]:
    """读取内置引擎写的 result.json（已经是标准 finding 结构）。

    ssrf-check / tls-check 自己就把结果整理成 finding 格式了，
    解析器只负责读出来，不做二次加工 —— 加工在引擎里做，
    那里拿得到完整上下文（响应体、证书、时延）。
    """
    try:
        with open(file_path) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception as e:
        logger.error(f"[generic] 解析 {file_path} 失败: {e}")
        return []


def parse_param_fuzz(file_path: str, output_dir: str) -> list[dict]:
    """内置参数 fuzzing 引擎的输出。

    引擎本身已经按标准 finding 结构输出（含 confidence / confidence_reason），
    这里只做去重和安全检查，不再重新推断。
    """
    results = []
    try:
        with open(file_path) as f:
            data = json.load(f)
        if not isinstance(data, list):
            return []
        seen = set()
        for item in data:
            if not isinstance(item, dict):
                continue
            title = item.get("title", "")
            host = item.get("host", "")
            key = (title, host)
            if key in seen:
                continue
            seen.add(key)

            evidence = item.get("evidence") or {}
            results.append({
                "title": title,
                "vuln_type": item.get("vuln_type", ""),
                "severity": item.get("severity", "medium"),
                "description": item.get("description", ""),
                "host": host,
                "evidence": evidence,
                "confidence": item.get("confidence", "medium"),
                "confidence_reason": item.get("confidence_reason", ""),
                "detail": None,
                "solution": None,
                "dedup_hash": _dedup_hash("param-fuzz", host, title),
            })
    except Exception as e:
        logger.error(f"[param-fuzz] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_nmap(file_path: str, output_dir: str) -> list[dict]:
    results = []
    try:
        tree = _safe_parse_xml(file_path)
        root = tree.getroot()
        for host in root.findall(".//host"):
            addr_el = host.find("address")
            if addr_el is None:
                continue
            addr = addr_el.get("addr", "")
            for port in host.findall(".//port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = port.get("portid", "")
                protocol = port.get("protocol", "tcp")
                service = port.find("service")
                svc_name = service.get("name", "") if service is not None else ""
                svc_product = service.get("product", "") if service is not None else ""
                svc_version = service.get("version", "") if service is not None else ""
                results.append({
                    "type": "asset",
                    "host": addr,
                    "port": int(portid),
                    "protocol": protocol,
                    "service": svc_name,
                    "product": svc_product,
                    "version": svc_version,
                    "title": f"{addr}:{portid} - {svc_name} {svc_product}",
                    "severity": "info",
                    "dedup_hash": _dedup_hash("nmap", addr, portid),
                })
    except Exception as e:
        logger.error(f"[nmap] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_nuclei(file_path: str, output_dir: str) -> list[dict]:
    results = []
    try:
        with open(file_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue

                host = item.get("host", item.get("matched-at", ""))
                template_id = item.get("template-id", "")
                info = item.get("info", {})
                severity = info.get("severity", "info").lower()
                name = info.get("name", template_id)
                desc = info.get("description", "")
                tags = info.get("tags", [])
                reference = info.get("reference", [])
                matcher_name = item.get("matcher-name", "")
                classification = info.get("classification", {})
                cvss_score = classification.get("cvss-score") or classification.get("cvss_score")
                cve = ""
                for tag in (tags if isinstance(tags, list) else tags.split(",")):
                    if tag.upper().startswith("CVE-"):
                        cve = tag.upper()
                        break
                if not cve and classification.get("cve-id"):
                    cve_ids = classification["cve-id"]
                    if isinstance(cve_ids, list) and cve_ids:
                        cve = cve_ids[0].upper()
                    elif isinstance(cve_ids, str):
                        cve = cve_ids.upper()

                results.append({
                    "title": f"{name} - {host}",
                    "vuln_type": _guess_vuln_type(tags, name),
                    "severity": severity,
                    "cvss_score": float(cvss_score) if cvss_score else None,
                    "description": desc,
                    # detail / solution 故意留空：由 backend 的知识库按 vuln_type 填。
                    # 原来这里塞的是 "Template: xxx / Matcher: xxx / Host: xxx",
                    # 客户看不懂，而且同一个漏洞每次都长得一样，没有信息量。
                    # 技术细节全部进 evidence，想深挖的人看得到，报告正文不占地方。
                    "detail": None,
                    "solution": None,
                    "evidence": {
                        "template_id": template_id,
                        "matcher": matcher_name,
                        "matched_cve": cve,
                        "references": reference if isinstance(reference, list) else [str(reference)],
                        "request": item.get("request", ""),
                        "response": item.get("response", "")[:2000],
                        "curl_command": item.get("curl-command", ""),
                        "template_description": desc,
                    },
                    "host": host,
                    "matched_cve": cve,
                    "dedup_hash": _dedup_hash("nuclei", host, template_id),
                })
    except Exception as e:
        logger.error(f"[nuclei] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_subfinder(file_path: str, output_dir: str) -> list[dict]:
    results = []
    try:
        with open(file_path) as f:
            for line in f:
                domain = line.strip()
                if domain:
                    results.append({
                        "type": "asset",
                        "host": domain,
                        "asset_type": "subdomain",
                        "title": f"子域名发现: {domain}",
                        "severity": "info",
                        "dedup_hash": _dedup_hash("subfinder", domain),
                    })
    except Exception as e:
        logger.error(f"[subfinder] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_httpx(file_path: str, output_dir: str) -> list[dict]:
    results = []
    try:
        with open(file_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue

                url = item.get("url", item.get("input", ""))
                status = item.get("status_code", 0)
                title = item.get("title", "")
                tech = item.get("tech", [])
                webserver = item.get("webserver", "")
                host = item.get("host", url)

                # httpx 的 port 是字符串（"8080"），Asset.port 是 Integer。
                # 原来没取这个字段，资产入库后端口永远是 None，
                # 界面上显示 "192.168.31.248:None"，也没法按端口去重
                # （同一 IP 上的 8080 和 8081 会被当成同一个资产）。
                raw_port = item.get("port")
                try:
                    port_val = int(raw_port) if raw_port not in (None, "") else None
                except (TypeError, ValueError):
                    port_val = None
                if port_val is None:
                    # 兜底：从 URL 里取
                    from urllib.parse import urlparse as _up
                    try:
                        port_val = _up(url).port
                    except Exception:
                        port_val = None

                protocol = item.get("scheme") or "http"

                results.append({
                    "type": "asset",
                    "host": host,
                    "port": port_val,
                    "protocol": protocol,
                    "url": url,
                    "status_code": status,
                    "title": f"{url} [{status}] {title}",
                    "server": webserver,
                    "tech_stack": tech,
                    "severity": "info",
                    "dedup_hash": _dedup_hash("httpx", url),
                })
    except Exception as e:
        logger.error(f"[httpx] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_sqlmap(file_path: str, output_dir: str) -> list[dict]:
    """解析 sqlmap 结果。

    **必须优先读 CSV，不是读 log。**
    原实现只 rglob("log")，而 sqlmap 的检出结论在
    `results-<时间>.csv` 里：

        Target URL,Place,Parameter,Technique(s),Note(s)
        http://x/sqli/?id=1&Submit=Submit,GET,id,BETU,

    实测这一行说明 id 参数同时命中 Boolean 盲注、Error-based、
    Time-based blind、UNION —— 四种技术都可用，是确凿的真漏洞。
    但 log 文件里没有 "injectable" 字样，于是解析器返回 []，
    任务显示 completed + 0 条。扫描对了，结果丢了。

    Technique 字母含义（sqlmap 官方）：
        B Boolean-based blind    E Error-based
        T Time-based blind       U UNION query
        S Stacked queries        Q Inline queries
    """
    import csv

    results = []
    base = Path(output_dir)

    TECH = {
        "B": "布尔盲注", "E": "报错注入", "T": "时间盲注",
        "U": "UNION 查询", "S": "堆叠查询", "Q": "内联查询",
    }

    # 1) 优先：多目标模式的汇总 CSV
    for csv_file in sorted(base.rglob("results-*.csv")):
        try:
            with open(csv_file, "r", encoding="utf-8", errors="replace", newline="") as f:
                rows = list(csv.DictReader(f))
        except Exception as e:
            logger.warning(f"[sqlmap] 读 CSV 失败 {csv_file}: {e}")
            continue

        for row in rows:
            url = (row.get("Target URL") or "").strip()
            param = (row.get("Parameter") or "").strip()
            place = (row.get("Place") or "GET").strip()
            techs = (row.get("Technique(s)") or "").strip()
            if not url or not param:
                continue

            tech_names = [TECH.get(c.upper(), c) for c in techs if c.strip()]
            tech_txt = "、".join(tech_names) if tech_names else "注入"

            detail = (
                f"sqlmap 确认 {place} 参数「{param}」存在 SQL 注入。\n"
                f"可用的注入技术：{tech_txt}（{techs}）。\n"
                f"报错注入和 UNION 说明可以**直接读出数据库内容**；"
                f"时间盲注说明即使页面不回显也能取数据。"
            )
            note = (row.get("Note(s)") or "").strip()
            if note:
                detail += f"\n补充：{note}"

            results.append({
                "title": f"SQL 注入 - {param} 参数（{tech_txt}）",
                "vuln_type": "sqli",
                "severity": "high",
                "description": f"{place} 参数 {param} 可注入，技术：{tech_txt}",
                "detail": detail,
                "solution": (
                    "1) 全部改用参数化查询（预编译语句），禁止字符串拼接 SQL；\n"
                    "2) 数据库账号按最小权限分配，Web 应用不应有 DROP/GRANT 权限；\n"
                    "3) 输入校验只作为补充，不能替代参数化。"
                ),
                "evidence": {
                    "url": url,
                    "parameter": param,
                    "place": place,
                    "techniques": techs,
                    "raw_row": dict(row),
                },
                "dedup_hash": _dedup_hash("sqlmap", url, param),
            })

    if results:
        return results

    # 2) 兜底：单目标模式的 log 文件
    for log_file in base.rglob("log"):
        try:
            content = log_file.read_text(errors="replace")
        except Exception:
            continue
        low = content.lower()
        if "injectable" not in low and "is vulnerable" not in low:
            continue
        target = log_file.parent.name
        results.append({
            "title": f"SQL 注入漏洞 - {target}",
            "vuln_type": "sqli",
            "severity": "high",
            "description": f"sqlmap 在 {target} 检测到 SQL 注入",
            "detail": content[:3000],
            "solution": "使用参数化查询，对用户输入做白名单校验。",
            "evidence": {"raw_log": content[:2000]},
            "dedup_hash": _dedup_hash("sqlmap", target),
        })

    return results


def _aggregate_dir_leaks(results: list[dict]) -> list[dict]:
    """把同一个版本库目录下的多条泄露合并成一条。

    现实里 `.git` 一旦暴露，dirsearch 会一条条扫出
    `.git/config`、`.git/HEAD`、`.git/index`、`.git/objects/`……
    实测 Pikachu 一个靶场出了 32 条 medium，全是同一个根因。

    客户看到 32 条会以为有 32 个问题，实际处理动作只有一件事：删掉 .git 目录。
    所以这里按顶级目录合并：保留一条最严重的，其余路径塞进 evidence。
    """
    from urllib.parse import urlparse
    from collections import OrderedDict

    MERGE_PREFIXES = (".git", ".svn", ".hg", ".bzr")

    buckets: dict[str, list[dict]] = {}
    others: list[dict] = []

    for r in results:
        if r.get("vuln_type") != "info_leak":
            others.append(r)
            continue
        title = r.get("title", "")
        # 从 "敏感文件暴露: http://host/.git/config [200]" 里取路径
        m = title.split(": ", 1)[-1].rsplit(" [", 1)[0]
        parsed = urlparse(m)
        parts = [p for p in (parsed.path or "").split("/") if p]
        prefix = "." + parts[0].lstrip(".") if parts else ""
        prefix = prefix.lower()
        if prefix in MERGE_PREFIXES:
            buckets.setdefault(prefix, []).append(r)
        else:
            others.append(r)

    merged = list(others)
    for prefix, items in buckets.items():
        if len(items) == 1:
            merged.extend(items)
            continue
        # 取最短的那个 URL 当主条目（一般是目录本身）
        items_sorted = sorted(items, key=lambda x: len(x.get("title", "")))
        head = items_sorted[0]
        sample = [i.get("title", "") for i in items_sorted[:5]]
        merged.append({
            **head,
            "severity": "high",   # 整个版本库可拉 = 源码全泄露，比单个 config 严重
            "title": f"{prefix}/ 版本库目录完整暴露（{len(items)} 个文件可访问）",
            "description": (
                f"{prefix} 目录可被直接访问，共发现 {len(items)} 个子路径（config / HEAD / "
                f"objects / refs 等）。攻击者可用现成工具（GitHack、dvcs-ripper）"
                f"完整还原源码，进而拿到数据库口令、API Key、内网地址。"
            ),
            "evidence": {"prefix": prefix, "count": len(items), "samples": sample},
            "dedup_hash": _dedup_hash("dirsearch-leak", prefix),
        })
    return merged


def parse_ffuf(file_path: str, output_dir: str) -> list[dict]:
    """解析 ffuf 的 JSON 输出（目录/路径爆破）。

    ffuf 的 -of json 结构：
        {"results": [{"status": 200, "url": "...", "length": 123, ...}],
         "commandline": "...", "config": {...}}

    收录规则（零漏洞站点实测后收紧）：
        200/301/302 + 敏感路径  → medium「敏感文件/目录可访问」
        200/301/302 + 普通路径  → **不收录**
        403/401/5xx             → 不收录

    为什么普通路径也不收：一个只有 4 个正常页面的站，ffuf + dirsearch
    报了 6 条「目录发现」，全是首页导航栏里就有的链接（/about /contact
    /products）。客户自己做的页面，报给他等于噪音，还会稀释真发现。
    全量路径清单在 output 目录的 result.json 里，需要时随时可查。
    """
    import json

    if not file_path or not Path(file_path).exists():
        return []

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except Exception:
        return []

    rows = data.get("results") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return []

    # 敏感路径词表：按「能不能真拿到东西」建，不用 admin 这种谁都能命中的泛词
    SENSITIVE = (
        ".git", ".svn", ".env", ".DS_Store", "Dockerfile", "docker-compose",
        "id_rsa", "id_dsa", ".ssh", "web.config", ".htaccess", ".htpasswd",
        "backup", ".sql", ".bak", ".zip", ".tar.gz", "config.php",
        "phpinfo", "install.php", "setup.php", "test.php", "info.php",
        "vendor/", "composer.json", "package.json", ".aws", ".npmrc",
        "swagger", "api-docs", ".well-known",
    )

    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        status = r.get("status")
        url = r.get("url") or ""
        length = r.get("length")
        redirect = r.get("redirectlocation") or ""

        # 403/401/5xx 只说明服务器拒绝，不代表存在可利用的东西
        if status in (401, 403) or (isinstance(status, int) and status >= 500):
            continue
        if status not in (200, 301, 302):
            continue

        low = url.lower()
        hit = next((s for s in SENSITIVE if s.lower() in low), "")

        if hit:
            # 301/302 只是重定向，没拿到任何内容 —— 说明目录存在但列表关闭，
            # 危险程度远低于「文件能下载」。实测 DVWA 的 /config/ 和 /database/
            # 都是 301，报 medium 偏高，客户会当成两件真问题。
            # 200 才是「真的能读到东西」。
            if status in (301, 302):
                sev = "low"
                title = f"敏感目录存在（重定向）- {hit}"
            else:
                sev = "medium"
                title = f"敏感文件/目录可访问 - {hit}"
            detail = (f"请求 {url} 返回 {status}，命中敏感路径特征「{hit}」。"
                      f"这类文件通常包含源码、凭据、备份数据或调试信息。")
            solution = ("1) 删除或移出 Web 根目录这些文件；\n"
                        "2) Nginx/Apache 配置禁止访问 .git、.env、*.sql、*.bak；\n"
                        "3) 上线前做一次目录扫描自检。")
        else:
            # 普通路径 200 不产生 finding。
            #
            # 判定依据（零漏洞站点实测）：一个只有 4 个正常页面的站点，
            # ffuf + dirsearch 报出 6 条「目录/路径发现」—— 全是首页导航栏里
            # 的链接（/about /contact /products）。客户打开网站自己就能看到，
            # 报出来只是噪音，还会稀释真正有价值的条目。
            #
            # 判据：这条信息对客户有决策价值吗？
            #   「你的站点有 /about 页面」—— 零价值，他自己做的
            #   「你的 .git 可下载」—— 高价值（走上面的敏感分支）
            #   「你的 /backup.zip 可下载」—— 高价值（命中敏感词）
            # 所以普通路径只记录、不报。真需要全量路径清单时，
            # 原始的 result.json 一直在 output 目录里，随时可查。
            continue

        out.append({
            "title": title,
            "vuln_type": "info_leak" if hit else "directory",
            "severity": sev,
            "description": detail,
            "detail": detail,
            "solution": solution,
            "evidence": {
                "url": url,
                "status": status,
                "length": length,
                "redirect": redirect,
                "matched": hit,
            },
            "dedup_hash": _dedup_hash("ffuf", r.get("host") or url, title),
        })

    return out


def parse_dirsearch(file_path: str, output_dir: str) -> list[dict]:
    """解析 dirsearch 的 JSON 结果。

    降噪是关键：dirsearch 默认字典会扫出成百上千条 403 ——
    `cgi-bin/awstats.pl [403]`、`cgi-bin/mt.cgi [403]` 这类，
    只说明「服务器拒绝访问」，不代表存在可利用的东西。
    把它们当 finding 会把报告淹掉（实测一个 Pikachu 靶场出了 83 条，
    其中 70+ 条是 cgi-bin 的 403）。

    收录规则：
        200 / 301 / 302 + 敏感路径  -> medium（真能访问，且是敏感文件）
        200 / 301 / 302 + 普通路径  -> info（只是个目录）
        403 及以上                  -> 丢弃（没证据说明有问题）

    敏感路径按「能直接拿到数据」判，不是按名字像不像。
    """
    results = []
    # 这些路径一旦 200，就是实打实的源码/配置/备份泄露
    sensitive_patterns = [
        ".git", ".svn", ".env", ".ds_store", ".bak", "backup",
        "config", "database", ".sql", ".log", "phpinfo",
        "wp-admin", "dockerfile", "docker-compose", "id_rsa",
        ".htpasswd", ".ssh", "web.config", ".idea", "vendor/",
    ]
    try:
        with open(file_path) as f:
            data = json.load(f)

        entries = data if isinstance(data, list) else data.get("results", [])
        for item in entries:
            url = item.get("url", "")
            status = int(item.get("status", 0) or 0)

            # 403/401/500 只说明「拒绝了」，不构成发现
            if status not in (200, 301, 302):
                continue

            path = (item.get("path", url) or url).lower()
            hit = next((p for p in sensitive_patterns if p in path), "")
            if hit:
                # 301/302 只说明目录在，没拿到内容；200 才是真能读
                severity = "low" if status in (301, 302) else "medium"
                title = f"敏感文件暴露: {url} [{status}]"
                vuln_type = "info_leak"
                desc = f"发现可直接访问的敏感路径（{hit}），HTTP {status}"
            else:
                # 普通路径 200/301/302 不产生 finding。
                # 零漏洞站点实测：一个只有 4 个正常页面的站，dirsearch + ffuf
                # 报出 6 条「目录发现」，全是首页导航栏的链接。
                # 客户自己就知道网站有这些页面，报出来只是噪音。
                # 真正该报的是敏感路径（走上面 if hit 分支）。
                continue

            results.append({
                "title": title,
                "vuln_type": vuln_type,
                "severity": severity,
                "description": desc,
                "host": url,
                "dedup_hash": _dedup_hash("dirsearch", url),
            })
    except Exception as e:
        logger.error(f"[dirsearch] Parse failed for {file_path}: {e}", exc_info=True)
    return _aggregate_dir_leaks(results)


def parse_whatweb(file_path: str, output_dir: str) -> list[dict]:
    """解析 whatweb 的 JSON 输出，产出 asset 指纹（不是 finding）。

    whatweb 说的是「这个站用什么搭的」，本身不是漏洞 —— 把它塞进
    findings 会把报告淹掉。正确做法是更新 asset 的指纹字段：
    客户在资产列表里能直接看到「Apache 2.4.41 / PHP 7.x / jQuery」，
    做技术栈评估和同版本 CVE 排查时用得上。

    输出结构（whatweb --log-json）：
        [{"target": "http://x", "http_status": 200,
          "plugins": {"Apache": {"version": ["2.4.41"]},
                      "PHP": {"version": ["7.4.3"]}, ...}}]
    """
    results = []
    try:
        with open(file_path) as f:
            data = json.load(f)
        if isinstance(data, dict):
            data = [data]

        for item in data:
            if not isinstance(item, dict):
                continue
            target = item.get("target", "")
            if not target:
                continue

            plugins = item.get("plugins") or {}
            if not isinstance(plugins, dict):
                plugins = {}

            # 从 target 拆出 host / port / url
            from urllib.parse import urlparse
            parsed = urlparse(target)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)

            # 挑一个「有版本号的主产品」作为 application，
            # 优先级：CMS/框架 > 语言 > Web 服务器
            PRIORITY = ["WordPress", "Drupal", "Joomla", "ThinkPHP", "Laravel",
                        "Spring", "Struts", "Nginx", "Apache", "IIS",
                        "Tomcat", "PHP", "ASP.NET", "jQuery"]
            product = version = ""
            for name in PRIORITY:
                if name in plugins:
                    meta = plugins[name]
                    product = name
                    if isinstance(meta, dict):
                        v = meta.get("version")
                        if isinstance(v, list) and v:
                            version = str(v[0])
                        elif isinstance(v, str):
                            version = v
                    break

            # 服务端头单独取（HTTPServer 插件里有 raw header）
            server = ""
            for key in ("HTTPServer", "Apache", "Nginx", "IIS"):
                meta = plugins.get(key)
                if isinstance(meta, dict):
                    strings = meta.get("string")
                    if isinstance(strings, list) and strings:
                        server = str(strings[0])
                        break

            # 技术栈全量存指纹，后面做版本比对时用得上
            tech_stack = {
                name: (meta if isinstance(meta, dict) else {"raw": meta})
                for name, meta in plugins.items()
            }

            results.append({
                "type": "asset",
                "asset_type": "url" if parsed.scheme else "ip",
                "host": host,
                "port": port,
                "protocol": parsed.scheme or "http",
                "url": target,
                "product": product,
                "version": version,
                "server": server,
                "tech_stack": tech_stack,
            })
    except Exception as e:
        logger.error(f"[whatweb] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_wafw00f(file_path: str, output_dir: str) -> list[dict]:
    """解析 wafw00f 的 JSON 输出。

    wafw00f 回答的是「前面有没有 WAF、是哪家的」，同样不是漏洞。
    有价值的地方在于：知道有 WAF 之后，扫描结果要打折看
    （打不进去可能不是没漏洞，是被拦了）。

    输出结构：
        {"detected": true, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc."}
    """
    results = []
    try:
        with open(file_path) as f:
            data = json.load(f)
        if isinstance(data, dict):
            data = [data]

        for item in data:
            if not isinstance(item, dict):
                continue
            if not item.get("detected"):
                continue
            target = item.get("url") or item.get("target") or ""
            if not target:
                continue

            from urllib.parse import urlparse
            parsed = urlparse(target) if "://" in target else urlparse(f"http://{target}")
            waf = item.get("firewall") or item.get("manufacturer") or "Unknown"

            results.append({
                "type": "asset",
                "asset_type": "url",
                "host": parsed.hostname or target,
                "port": parsed.port or (443 if parsed.scheme == "https" else 80),
                "protocol": parsed.scheme or "http",
                "url": target,
                "server": f"WAF: {waf}",
                "tech_stack": {
                    "waf": {
                        "name": waf,
                        "manufacturer": item.get("manufacturer", ""),
                    }
                },
            })
    except Exception as e:
        logger.error(f"[wafw00f] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_generic(output_dir: str, output_path: str, fmt: str) -> list[dict]:
    """兜底解析：**不产生 finding**。

    这里原来会把整个输出文件塞成一条 info 级「漏洞」——
    结果是 whatweb / wafw00f / httpx 这类没有专用解析器的引擎，
    每次扫描都往报告里灌 3-4 条 "Raw output from /output/result.json"。
    客户拿到报告会以为这些是漏洞。

    这些引擎的价值在「资产指纹」（技术栈、WAF、状态码），
    应该进 assets 而不是 findings。原始文件留在 scan_output 里可查，
    不占用报告篇幅。

    真正需要出 finding 的引擎，都在下面有专用解析器；没有的说明
    我们还不认识它的输出格式 —— 那就不要假装认识了。
    """
    logger.debug(f"[generic] 引擎 {fmt} 无专用解析器，原始输出保留在 {output_path}，不入报告")
    return []


def _guess_vuln_type(tags, name: str) -> str:
    name_lower = name.lower()
    tag_str = ",".join(tags) if isinstance(tags, list) else str(tags)
    combined = f"{name_lower} {tag_str}".lower()
    mapping = {
        "sqli": ["sqli", "sql-injection", "sql injection"],
        "xss": ["xss", "cross-site scripting"],
        "rce": ["rce", "remote-code-execution", "command-injection"],
        "ssrf": ["ssrf", "server-side request"],
        "lfi": ["lfi", "local-file-inclusion", "file-inclusion"],
        "file_upload": ["file-upload", "upload"],
        "xxe": ["xxe", "xml-external"],
        "auth_bypass": ["auth-bypass", "authentication-bypass", "unauth"],
        "info_leak": ["info-disclosure", "information-disclosure", "exposure", "config"],
        "deserialization": ["deserialization", "deserialize"],
    }
    for vuln_type, keywords in mapping.items():
        if any(kw in combined for kw in keywords):
            return vuln_type
    return "other"


def parse_afrog(file_path: str, output_dir: str) -> list[dict]:
    """Parse afrog JSON output — similar to nuclei but different field names."""
    results = []
    try:
        with open(file_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue

                url = item.get("target", item.get("url", ""))
                poc_id = item.get("pocId", item.get("poc_id", ""))
                severity = item.get("severity", "info").lower()
                vuln_name = item.get("vulName", item.get("name", poc_id))
                result_status = item.get("result", "")

                if result_status in ("failed", "false"):
                    continue

                results.append({
                    "title": f"{vuln_name} - {url}",
                    "vuln_type": _guess_vuln_type([], vuln_name),
                    "severity": severity,
                    "description": f"PoC: {poc_id}",
                    "detail": f"Target: {url}\nPoC ID: {poc_id}\nResult: {result_status}",
                    "host": url,
                    "dedup_hash": _dedup_hash("afrog", url, poc_id),
                })
    except Exception as e:
        logger.error(f"[afrog] Parse failed for {file_path}: {e}", exc_info=True)
    return results


def parse_fscan(file_path: str, output_dir: str) -> list[dict]:
    """Parse fscan text output — line-based mixed asset/vuln results."""
    results = []
    result_file = Path(output_dir) / "result.txt"
    if not result_file.exists():
        result_file = Path(file_path)
    if not result_file.exists():
        return []

    try:
        content = result_file.read_text(errors="replace")
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue

            if "[+]" in line and ("open" in line.lower() or "alive" in line.lower()):
                parts = line.split()
                for p in parts:
                    if ":" in p and not p.startswith("["):
                        host_port = p.split(":")
                        if len(host_port) == 2:
                            try:
                                port = int(host_port[1])
                                results.append({
                                    "type": "asset",
                                    "host": host_port[0],
                                    "port": port,
                                    "asset_type": "ip",
                                    "title": f"{host_port[0]}:{port} open",
                                    "severity": "info",
                                    "dedup_hash": _dedup_hash("fscan", host_port[0], str(port)),
                                })
                            except ValueError:
                                pass

            elif any(tag in line for tag in ["[+]", "[*]", "vuln", "MS17", "CVE", "poc"]):
                if "open" not in line.lower() and "alive" not in line.lower():
                    severity = "high" if any(s in line for s in ["MS17", "CVE", "RCE"]) else "medium"
                    results.append({
                        "title": line[:200],
                        "vuln_type": "other",
                        "severity": severity,
                        "detail": line,
                        "found_by": "fscan",
                        "dedup_hash": _dedup_hash("fscan", line[:100]),
                    })
    except Exception as e:
        logger.error(f"[fscan] Parse failed for {file_path}: {e}", exc_info=True)
    return results