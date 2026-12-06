"""漏洞详情知识库。

为什么放在代码里而不是数据库：
1. 部署即用 —— 客户拿到就能看到「这漏洞是什么、怎么修」，不需要等数据同步
2. 可审计 —— 每条建议都在 git 里，谁改的、改成什么一目了然
3. 离线可用 —— 客户环境常无外网，不能依赖在线知识库

每条包含五部分，对应客户最关心的五个问题：
    what     这是什么问题（用业务语言，不是安全术语）
    impact   能造成什么后果（真实场景，不是"可能被利用"）
    fix      怎么修（具体到代码/配置，不是"加强输入校验"）
    verify   怎么确认修好了（可执行的验证步骤）
    cwe      标准编号（给甲方安全部门对账用）

解析器产出的 finding 里如果没有 detail/solution，入库前按 vuln_type 补齐。
"""

from typing import TypedDict


class VulnDetail(TypedDict):
    what: str
    impact: str
    fix: str
    verify: str
    cwe: str


# 按 vuln_type 索引。解析器产出的 vuln_type 必须和这里的 key 对得上。
VULN_DETAILS: dict[str, VulnDetail] = {
    "rce": {
        "what": "远程代码执行：攻击者可以让服务器执行任意命令。"
                "通常由反序列化、模板注入、表达式解析或组件已知漏洞引起。",
        "impact": "攻击者可完全控制该服务器：读取数据库、窃取凭据、横向移动到内网其他主机、"
                  "植入后门。这是最高危的一类问题，等同于服务器已失守。",
        "fix": "1) 立即升级存在漏洞的组件到官方修复版本；\n"
               "2) 若无法立即升级，在 WAF 上针对该路径加拦截规则，并关闭不必要的功能模块；\n"
               "3) 该主机上的账号密码、API Key 一律视为已泄露，全部轮换。",
        "verify": "用同一 PoC 再打一次，应当返回错误或无回显；"
                  "同时检查服务器日志，确认攻击尝试被记录但未成功。",
        "cwe": "CWE-94 (Code Injection)",
    },
    "csrf": {
        "what": "跨站请求伪造（CSRF）：应用修改状态的操作没有校验请求来源，"
                "攻击者只要诱导已登录用户在别的页面点击一下，就能以该用户身份完成转账、改密码、加管理员等操作。",
        "impact": "攻击者无需知道用户密码即可冒用其身份执行任意业务操作；"
                  "管理员被利用时可直接导致整个系统被接管。GET 方式的 CSRF 更危险——"
                  "一条图片链接就能触发。",
        "fix": "1) 所有修改状态的请求（改密、转账、删数据）改为 POST/PUT/DELETE，不要用 GET；\n"
               "2) 关键表单加一次性 CSRF Token（服务端生成、随表单下发、提交时校验），"
               "Token 要绑定用户会话；\n"
               "3) Cookie 设置 SameSite=Lax 或 Strict；\n"
               "4) 敏感操作（改密、绑卡）要求二次确认或重新输入密码。",
        "verify": "在未携带 Token 的情况下重放该请求，服务端应返回 400/403；"
                  "用另一个站点的页面构造同名表单提交，应被拒绝。",
        "cwe": "CWE-352 (Cross-Site Request Forgery)",
    },
    "tls_misconfig": {
        "what": "TLS 配置不当：证书过期、自签名、域名不匹配，或仍接受 TLS 1.0/1.1 等已被淘汰的协议。",
        "impact": "证书问题会让用户看到浏览器安全警告、养成忽略警告的习惯，"
                  "并为中间人攻击创造条件；过旧协议存在已知弱点（BEAST、POODLE），"
                  "加密流量可被解密；在等保/密评中属于直接不符合项。",
        "fix": "1) 使用受信任 CA 签发的证书，配置自动续期（如 Let's Encrypt + certbot）；"
               "证书域名要覆盖实际访问的所有域名（含 www、API 子域）；\n"
               "2) 禁用 TLS 1.0/1.1，只保留 TLS 1.2/1.3；\n"
               "3) 禁用 RC4、3DES、SHA-1 等弱套件；\n"
               "4) 开启 HSTS，并配置完整的证书链（含中间证书）。",
        "verify": "用 openssl s_client -connect <host>:443 -tls1 应握手失败；"
                  "浏览器访问不出现证书警告；SSL Labs 评级应在 A 以上。",
        "cwe": "CWE-295 (Improper Certificate Validation)",
    },
    "sqli": {
        "what": "SQL 注入：应用把用户输入直接拼进 SQL 语句，导致输入被当作 SQL 代码执行。",
        "impact": "攻击者可读取、修改、删除数据库任意数据，包括用户密码哈希、个人信息；"
                  "在数据库权限较高时还可以执行系统命令。",
        "fix": "1) 全部改用参数化查询（预编译语句），禁止字符串拼接 SQL；\n"
               "2) 数据库账号按最小权限分配，Web 应用不应有 DROP/GRANT 权限；\n"
               "3) 输入校验只作为补充，不能替代参数化。",
        "verify": "在注入点提交 ' OR '1'='1，应返回正常但无异常数据；"
                  "提交 ' AND 1=2 与 ' AND 1=1 的响应应一致。",
        "cwe": "CWE-89 (SQL Injection)",
    },
    "xss": {
        "what": "跨站脚本：应用把用户输入原样输出到页面，浏览器会把它当代码执行。",
        "impact": "攻击者可在受害者浏览器里执行脚本，窃取 Cookie/Token、"
                  "冒充用户操作、篡改页面内容。存储型 XSS 影响所有访问该页面的用户。",
        "fix": "1) 输出时按上下文转义（HTML/属性/JS/URL 分别处理）；\n"
               "2) 设置 Content-Security-Policy 限制脚本来源；\n"
               "3) 敏感 Cookie 加 HttpOnly，降低被窃取的影响。",
        "verify": "在注入点提交 <script>alert(1)</script>，页面应显示原文而不是弹窗；"
                  "查看响应体确认已转义为 &lt;script&gt;。",
        "cwe": "CWE-79 (Cross-site Scripting)",
    },
    "info_leak": {
        "what": "敏感信息泄露：服务器上本不应公开的文件或页面可被直接访问，"
                "包括源码目录、配置文件、备份文件、调试页面。",
        "impact": "攻击者可据此获取数据库口令、API Key、源码逻辑、内网地址，"
                  "为后续入侵铺路。这类问题本身不直接失守，但会显著降低攻击门槛。",
        "fix": "1) 把这类文件移出 Web 根目录，或加访问控制；\n"
               "2) 关闭调试模式与目录列表；\n"
               "3) 检查部署流程，确认打包时没有把 .git / .env / 备份文件带上线。",
        "verify": "重新访问该 URL，应返回 403 或 404；"
                  "同时用 dirsearch 复扫，确认同类路径不再暴露。",
        "cwe": "CWE-538 (File and Directory Information Exposure)",
    },
    "directory": {
        "what": "目录或路径可被枚举：服务器返回了不该暴露的路径信息，"
                "攻击者可以据此摸清应用结构。",
        "impact": "单独看危害有限，但会为攻击者提供攻击面地图，"
                  "配合其他漏洞可显著提高入侵成功率。",
        "fix": "关闭目录列表（Apache 的 Options -Indexes、Nginx 的 autoindex off）；"
               "管理后台、上传目录加上访问控制。",
        "verify": "访问该路径应返回 403/404，而不是文件列表或目录内容。",
        "cwe": "CWE-548 (Information Exposure Through Directory Listing)",
    },
    "lfi": {
        "what": "本地文件包含：应用把用户输入当作文件路径读取，"
                "攻击者可读取服务器上的任意文件，或配合日志投毒执行代码。",
        "impact": "可读取 /etc/passwd、配置文件、源码；"
                  "若可包含日志文件，可进一步升级为远程代码执行。",
        "fix": "1) 不要用用户输入拼接文件路径，改用白名单映射；\n"
               "2) 用 basename() 去掉路径分隔符；\n"
               "3) 限制可包含目录，用 open_basedir 之类的机制兜底。",
        "verify": "提交 ../../../../etc/passwd，应被拒绝或返回固定文件，而不是系统文件内容。",
        "cwe": "CWE-98 (PHP Remote File Inclusion) / CWE-22 (Path Traversal)",
    },
    "ssrf": {
        "what": "服务端请求伪造：应用替用户发起请求，攻击者可让服务器访问内网地址。",
        "impact": "可探测内网拓扑、访问云元数据接口获取临时凭据、"
                  "攻击内网未授权服务。在云环境下危害尤其大。",
        "fix": "1) 对目标地址做白名单校验，禁止内网段与元数据地址；\n"
               "2) 解析 DNS 后校验最终 IP，防止 DNS Rebinding；\n"
               "3) 禁止跟随重定向，或对重定向目标再做一次校验。",
        "verify": "提交内网地址（如 127.0.0.1、169.254.169.254），应被拒绝并记录日志。",
        "cwe": "CWE-918 (Server-Side Request Forgery)",
    },
    "unauth": {
        "what": "未授权访问：接口或管理功能没有鉴权，任何人可直接调用。",
        "impact": "攻击者无需账号即可读取数据或执行操作，"
                  "常见于管理后台、内部 API、中间件控制台。",
        "fix": "1) 在网关或框架层统一加鉴权，不要依赖前端隐藏菜单；\n"
               "2) 管理接口限制来源 IP；\n"
               "3) 中间件控制台改默认口令并限制访问。",
        "verify": "不带 Token 直接请求该接口，应返回 401/403。",
        "cwe": "CWE-306 (Missing Authentication for Critical Function)",
    },
    "weak_password": {
        "what": "弱口令：服务使用默认口令、常见口令或可被猜解的密码。",
        "impact": "攻击者可直接登录，取得该服务的全部权限。"
                  "弱口令是最常见的失守原因之一。",
        "fix": "1) 立即修改为高强度口令并启用多因素认证；\n"
               "2) 强制口令策略（长度、复杂度、定期更换）；\n"
               "3) 限制登录失败次数并加锁定机制。",
        "verify": "用原弱口令登录应失败；用新口令可正常登录且 MFA 生效。",
        "cwe": "CWE-521 (Weak Password Requirements)",
    },
    "deserialization": {
        "what": "不安全反序列化：应用把不可信数据反序列化为对象，"
                "攻击者可构造恶意序列化数据触发任意代码执行。",
        "impact": "通常直接导致远程代码执行，危害等同 RCE。",
        "fix": "1) 不要反序列化不可信来源的数据；\n"
               "2) 使用带类型白名单的安全反序列化机制；\n"
               "3) 升级存在已知 gadget chain 的依赖库。",
        "verify": "提交构造的恶意序列化数据，应被拒绝而不是执行。",
        "cwe": "CWE-502 (Deserialization of Untrusted Data)",
    },
    "file_upload": {
        "what": "任意文件上传：上传接口没有严格校验文件类型和内容，"
                "攻击者可上传可执行脚本。",
        "impact": "若上传目录可被 Web 访问且能执行脚本，直接导致远程代码执行；"
                  "即使不能执行，也可能被用于钓鱼、存储型 XSS、占用磁盘。",
        "fix": "1) 白名单校验扩展名和 MIME，不要用黑名单；\n"
               "2) 校验文件头魔数，确认内容与扩展名一致；\n"
               "3) 上传目录关闭脚本执行权限（Nginx 里 location 不交给 PHP）；\n"
               "4) 文件重命名为随机串，避免路径猜测。",
        "verify": "上传 .php/.jsp 等脚本文件应被拒绝；上传合法图片应能成功但不能被当作脚本执行。",
        "cwe": "CWE-434 (Unrestricted Upload of File with Dangerous Type)",
    },
    "xxe": {
        "what": "XML 外部实体注入：XML 解析器允许引用外部实体，"
                "攻击者可借此读取本地文件或发起内网请求。",
        "impact": "可读取服务器任意文件（含凭据）、探测内网、"
                  "在特定环境下配合其他漏洞实现代码执行。",
        "fix": "1) 解析 XML 时禁用外部实体（如 Python 的 resolve_entities=False）；\n"
               "2) 优先使用不带实体解析的解析器（如 defusedxml）；\n"
               "3) 若业务不需要 DTD，直接禁用。",
        "verify": "提交带 <!ENTITY> 的 XML，应被拒绝或实体不被解析（不返回文件内容）。",
        "cwe": "CWE-611 (Improper Restriction of XML External Entity Reference)",
    },
    "auth_bypass": {
        "what": "认证绕过 / 未授权访问：接口或功能没有有效鉴权，"
                "或者鉴权可被简单绕过（如只在前端校验、Token 可伪造）。",
        "impact": "攻击者无需账号即可访问数据或执行操作，"
                  "常见于管理后台、内部 API、中间件控制台。",
        "fix": "1) 鉴权放在服务端统一处理，不要依赖前端隐藏菜单；\n"
               "2) 每个接口独立校验权限，不要只校验「是否登录」；\n"
               "3) 管理接口限制来源 IP 并加二次认证；\n"
               "4) 中间件控制台改默认口令、限制访问。",
        "verify": "不带 Token 或带无效 Token 直接请求该接口，应返回 401/403；"
                  "用低权限账号访问高权限接口，应被拒绝。",
        "cwe": "CWE-306 (Missing Authentication) / CWE-639 (Authorization Bypass)",
    },
    # 历史别名，解析器可能产出这两个
    "unauth": {
        "what": "未授权访问：接口或管理功能没有鉴权，任何人可直接调用。",
        "impact": "攻击者无需账号即可读取数据或执行操作。",
        "fix": "1) 服务端统一加鉴权；\n2) 管理接口限制来源 IP；\n3) 中间件改默认口令。",
        "verify": "不带 Token 请求应返回 401/403。",
        "cwe": "CWE-306 (Missing Authentication for Critical Function)",
    },
}


def enrich(vuln_type: str | None, title: str = "") -> dict:
    """按 vuln_type 补齐 detail 和 solution。

    返回可直接写进 Finding 的字段：
        detail    = 这是什么 + 影响（客户看这两段就懂）
        solution  = 怎么修 + 怎么验证（工程师照着做）

    找不到对应类型时返回空 dict，调用方保持原值不覆盖 ——
    宁可没有详情，也不要塞一段错的。
    """
    if vuln_type and vuln_type in VULN_DETAILS:
        d = VULN_DETAILS[vuln_type]
        detail = (
            f"【问题说明】\n{d['what']}\n\n"
            f"【影响范围】\n{d['impact']}\n\n"
            f"【标准分类】\n{d['cwe']}"
        )
        solution = (
            f"【修复建议】\n{d['fix']}\n\n"
            f"【验证方法】\n{d['verify']}"
        )
        return {"detail": detail, "solution": solution}
    return {}
