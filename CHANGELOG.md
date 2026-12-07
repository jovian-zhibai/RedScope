# Changelog

> 完整历史见 [Releases](https://github.com/jovian-zhibai/RedScope/releases)。
> 本文件只记录近期的结构性改动。

## v2.3.0 (2026-12-07)

「能交付」版本。这一版把「功能都在但跑不出结果」的问题清完了。

### 检测能力

- **新增 SSRF 检测**（内置引擎）：自动识别 url/ip/host/server 类参数，
  检测云元数据读取、本机服务访问、时延异常三种证据等级
- **新增 TLS 配置检测**（内置引擎）：证书过期 / 自签名 / 域名不匹配 /
  协议版本过旧 / 接受 TLS 1.0
- **sqlmap 换镜像**：`paoloo/sqlmap`（manifest v1 拉不动）→ `parrotsec/sqlmap`
- **ffuf 换镜像**：`ffuf/ffuf`（名称失效）→ `parrotsec/ffuf`
- **afrog 默认关闭**：官方无 Docker 镜像，能力与 nuclei 重叠
- 引擎白名单补上 sqlmap / ffuf —— 之前即使装了镜像也会被 scan-runner 拒绝

### 修复的关键问题

- **插件开关完全无效**：列表硬编码 `is_enabled: True`，扫描时也不检查，
  客户以为禁用了某引擎，实际每次扫描都还在跑。现在开关写库 + 同步内存 +
  扫描跳过，启动时把库里的状态灌回内存
- **插件 toggle 500**：SQLAlchemy 表达式里混了 Python 的 `False`，
  非数字 ID 直接 TypeError
- **缺删除端点**：用户停用、知识条目删除都返回 405
- **docker.sock GID 探测错误**：macOS/OrbStack 下 `/var/run/docker.sock`
  是符号链接，`stat` 不加 `-L` 读到的是链接自身的组（daemon=1），
  scan-runner 访问不了 docker → `/health` 503 → backend 起不来 → 全平台挂
- **爬虫只跟一层链接**：1000 页的站点只扫到 6 页，BFS 改造后能爬到 150 页

### 界面

- **删除 V1 界面**：V1/V2 是同一套页面配两套壳，统一到 V2；
  31 条旧路由改为重定向，书签不失效
- **Element Plus 按需引入**：vendor chunk 从 958 kB 降到按组件拆分，
  首屏 JS 从 ~1.4 MB 降到 ~500 kB（gzip 430 kB → 140 kB）
- **图标按需注册**：原来全量注册约 1000 个，实际只用 20 个
- **中文 locale**：24 个页面的表格空状态从英文「No Data」改为中文
- **补 404 页**：访问不存在的地址不再白屏
- **项目管理加操作列**：原来表格没有任何操作入口，建错的项目只能走 API 删

### 文档

- 新增 `docs/使用指南.md`：按一次真实交付的流程走完全程
- README 引擎表更新为 16 个引擎，标注实测状态

### 误报率实测（同日追加）

没有客户的真实目标，也能算误报率 —— 关键是**误报和漏报要用相反的对照物**：

| 要验什么 | 用什么 | 判据 |
|---|---|---|
| 漏报（该报没报） | 已知漏洞靶场 | 洞是人为放的，没报出来就是 bug |
| 误报（报了但不是） | **自己造的零漏洞站点** | 每个字节都可控，出任何一条都是误报 |

`scripts/clean_site.py` 是对照站点：4 个页面 200、其余 404，
**完全不解析 query**（`?id=1'` 与 `?id=1` 返回的响应 md5 相同），
404 不回显路径（回显会让 XSS 检测器误判成 payload 反射）。

11 个 HTTP 引擎扫它的结果：

- **首轮 6 条误报，全部来自 ffuf + dirsearch**，全是首页导航栏里就有的
  链接（/about /contact /products）。9/11 引擎完全干净，没有一条
  high/medium 误报。
- 改法：普通路径 200 不产生 finding，只有敏感路径（`.git` `.env`
  `backup` `id_rsa` 等）才报。判据是「这条信息对客户有没有决策价值」——
  「你的站点有 /about 页面」零价值，「你的 .git 可下载」高价值。
- 降噪后**零漏洞站点 0 条**，同时 DVWA 上的 `.git` 泄露仍然照报。

### 三个引擎「看着在工作其实全废」

- **TLS 的证书检测整个是死的**：`verify_mode = CERT_NONE` 时
  `getpeercert()` 返回**空 dict**，于是 `subject`/`issuer`/`notAfter`
  全是空 —— 自签名、过期、域名不匹配三个检测全部失效，只报协议版本
  （那个来自 `ssock.version()`，唯一活的字段）。改成拿 `binary_form`
  （DER）再解码。自签名靶场实测：修前 0 条，修后 3 条。
  另外 `WRONG_VERSION_NUMBER` / `UNEXPECTED_EOF` 表示「这个端口不是 TLS」，
  在 HTTP 端口上测 TLS 报「握手失败」是纯粹误报，已排除。
- **SSRF 只认 AWS 元数据格式**：`META_SIGNS` 里全是 `ami-id`/`instance-id`
  这类 AWS 特征，而**阿里云返回 `AccessKeyId`/`SecurityToken`、
  腾讯云返回 `TmpSecretId`** —— 国产云客户环境里最高危的「云元数据可读」
  直接漏报。已扩展到覆盖阿里云/腾讯云/Azure/GCP。
  另修两处：命中元数据后 `break` 掉 payload 循环（本机服务不测了，攻击面
  看起来比实际小）；本机服务判定要求 body 里有 nginx 字样且长度 >200
  （真实内网 API 常返回几十字节 JSON 会被漏，而且服务器特征该看
  `Server` 响应头而不是从 body 搜字符串）。
- **越权检测跳过时不说明原因**：需要 2 个账号 + 正确的 security 档位，
  缺任何一个直接返回 0 条，界面上只显示「越权访问 0 条」—— 看起来像
  目标没问题，实际根本没测。现在明确写出缺什么、去哪里配。
  实测：不传账号 = 警告 + 0 条；不传档位 = 提示 + 0 条；
  传账号 + low = 1 条 high（`/vulnerabilities/authbypass`）。

### 自检机制

`scripts/selfcheck.py` 把已知失败模式固化成 10 条断言，每条都能真失败：
每个插件都有解析器 / 内置引擎在策略预设里 / 没有未定义的 logger /
项目配置字段真的被使用 / 去重指纹不含引擎名 / 插件开关生效 /
仪表盘数字等于实际数据 / 关键接口有数据 / 漏洞详情字段完整。

`scripts/verify_all.sh` 一条命令跑双向验证（结构层 + 误报 + 漏报）。
**只测一个方向是骗人的**：只测误报会得到「什么都不报」的废引擎，
只测检出会得到「什么都报」的噪音制造机。

### 其它修复

- **去重合并后列表仍显示两条**：`_merge_group` 只设 `fix_status="merged"`
  没软删，而列表只过滤 `deleted_at` —— 客户看到「一条主记录 + 一条
  `[已合并到 #3]`」，去重等于白做
- **扫描记录 `engines` 为空**：创建时存的是用户的空数组，worker 内部才解析
  预设。界面「引擎」列空的，客户不知道跑了什么
- **插件 yaml 结构不一致**：tls-check / ssrf-check 用扁平的 `output_path`，
  而 `PluginConfig` 读 `output.path` —— 读不到退化成默认 `result.txt`，
  引擎写 `result.json` 永远找不到。改 yaml + 兼容旧写法 +
  解析入口加第二层兜底
- **`toggle` 只能翻转不能设置**：连续调用两次会翻回去，重试和批量运维会踩。
  改成传 `enabled` 则幂等设置
- **报告「复现步骤」挂的是知识库文案**：`detail` 装的是【问题说明】，
  客户照着复现不了。改成从 `evidence` 取实测的 param/payload/状态码/报错原文
- **`database.py` / `notify.py` / `scanning.py` 用了未定义的 logger**：
  第一个只在首次部署创建管理员时执行，会 NameError 导致没管理员可登录

### 交付前的清理（同日追加）

模拟真实客户从零走一遍时又翻出一批，都是「功能在但结果不对」这一类：

- **扫描策略预设里一个内置引擎都没有**：`quick / standard / deep` 只含
  nmap、nuclei、httpx、dirsearch —— 参数注入、XSS、文件包含、越权、SSRF
  全都不在预设里。用户按常规操作跑，报告里只有目录和 CVE，真漏洞一个没有。
  这类缺口最伤：任务显示「已完成 100%」，看起来什么都跑了。
- **容器引擎从来不登录**：只有 `auth_config` 里已有 cookie 时才注入，
  而用户在界面上填的是「登录地址 / 账号 / 密码」。结果 sqlmap、nuclei、
  dirsearch 全是匿名扫，每个请求被 302 到登录页 —— 日志里
  `got a 302 redirect to login.php`，报告写「未发现漏洞」。
  现在编排层先真登录一次换 session cookie 再下发命令。
- **漏洞去重从来没生效过**：`findings.dedup_hash` 由各解析器生成，
  但每个解析器都把引擎名算进了指纹，同一漏洞被 nuclei 和 param-fuzz
  各报一次时指纹不同，按指纹分组的 `dedup_findings` 永远合不上。
  实测库里 `fix_status='merged'` 的记录数是 0。改成统一的
  「域名 + 漏洞类型 + 路径」指纹，不含引擎名。
- **数据库只有主键索引**：`findings` 按 `project_id` 查是全表扫描。
  测试库 332 条感觉不出来，客户一个项目跑几次就是几万条，漏洞列表页会卡死。
  启动时自动补 23 个业务索引（全部 `IF NOT EXISTS`，幂等）。
- **授权到期提醒是个空壳**：`notify.py` 里早就有 `notify_auth_expiring`，
  但没有任何定时任务调用它。渗透授权过期后继续扫是违法的，不能靠人记 ——
  接入每天 09:00 检查（剩 7/3/1 天、已过期）。
- **仪表盘和全局列表不过滤软删项目**：`delete_project` 只写 `deleted_at`，
  但统计和列表查询不检查这个字段。客户删完项目看数字没变，会以为删除没生效。
- **缺两条知识库条目**：CSRF 和 TLS 配置错误的 `vuln_type`
  （`csrf` / `tls_misconfig`）在 `vuln_details` 里没有对应 key，
  这两类漏洞的报告里「问题说明 / 修复建议」是空的。
- **ffuf 目标 URL 缺 `/FUZZ`**：启动即报
  `Keyword FUZZ defined, but not found in URL`，拿整个 URL 发一次请求就结束。
  用户不该需要记工具细节，现在自动补。
- **字典挂载的路径判断写在容器内**：判断的是宿主路径（`/Users/...`），
  在容器里必然不存在 → 一个字典都没挂上 → `stat /wordlists/common.txt: no such file`。
- **healthcheck 依赖 curl，但 Dockerfile 里 apt 装不上**：国内源经常
  `Unable to locate package curl`，整条构建链挂掉，`compose up` 再静默复用旧镜像。
  去掉 curl（代码里根本没用到），healthcheck 改 python；apt 换清华源；
  顺带删掉 backend 里纯属浪费的 nmap / proxychains4（它们只用来生成配置文本，
  真正的扫描跑在独立容器里）。
- **项目页「加载失败」和「暂无数据」同时显示**：两种状态都走 el-table 的
  空状态，红字报错配「暂无数据」，客户会以为数据被删了。现在分开渲染，
  失败时给出具体原因（401 过期 / 403 无权限 / 5xx 服务端 / 连不上）和重试按钮。

### 运维脚本

- `scripts/doctor.sh` —— 部署后自检 9 项：容器 / API / scan-runner 的 docker
  连接 / 表结构 / 业务索引 / 插件 / 引擎镜像 / 字典 / 磁盘 / 端口绑定。
  这套栈任何一环不通，表现都是「能打开页面但扫不出结果」，光看进程状态看不出来。
- `scripts/purge_deleted.py` —— 彻底清理软删项目。`projects` 被 23 张表用
  NO ACTION 外键引用，且表间还有依赖（`findings.asset_id → assets`），
  直接删会连环报错。改成动态发现关联表 + 多轮重试，审计日志置空保留。
- `scripts/verify_ffuf_sqlmap.py` / `scripts/user_journey.py` ——
  两个坏引擎的端到端复测、模拟真实客户从建项目到出报告的 10 步流程
- `scripts/backup.sh` 补恢复功能 + 报告文件备份（只备数据库不够，
  交付给客户的 docx 在容器卷里）
- `celery_beat` / `frontend` 补日志上限（原来无限增长）

## v1.0.0 (2026-06-24)

首个发布版本。

### 核心功能
- 项目管理：实战/靶场/研究三种模式，项目归属隔离
- 边界管理：白名单/黑名单/越界阻断/云厂商报备/紧急停止
- 资产测绘：子域名/端口/指纹识别
- 漏洞扫描：8种工具插件化(nmap/nuclei/subfinder/httpx/sqlmap/dirsearch/afrog/fscan)
- 漏洞情报：NVD/CNVD多源聚合
- 智能关联：指纹→漏洞被动匹配、攻击链推演、综合风险评分、结果去重
- 手工测试：4套逻辑漏洞Checklist、Payload武器库、协同防撞车
- AI安全测试：LLM Prompt注入/数据泄露/越权测试(OWASP LLM Top 10)
- 代理隧道：节点管理/链式代理/自动路由/隧道命令生成
- 凭据管理：多类型凭据 Fernet 加密存储
- Shell管理：已控主机看板/权限跟踪
- 攻击时间线：自动记录+ATT&CK自动映射+热力图
- 战后清理：自动清理清单生成
- 报告生成：Word报告+LLM辅助写作
- 基线合规：等保三级Linux/Windows/MySQL/Redis基线(29项)
- 红蓝对抗：护网计分板
- 工单审批：全流程工单流转(manager+权限)
- 多租户：租户隔离(admin权限)
- 客户门户：客户独立登录/查看漏洞/申请复测(IDOR防护)
- 集成终端：Web终端(JWT鉴权)
- 通知告警：企业微信/钉钉/飞书
- 导入导出：CSV/Nessus导入、漏洞CSV导出、项目归档
- 流水线编排：DAG扫描流水线+3套预设
- 离线部署：一键打包离线安装

### 安全架构
- Scan Runner 独立服务：Backend 零 Docker 权限，扫描通过 HTTP API 委托给隔离的 Runner
- JWT 认证 + RBAC 四级角色(admin/manager/engineer/viewer)
- 项目归属校验：66个路由全覆盖，创建者私有+admin放行
- 输入净化：白名单正则+危险字符拦截，subprocess_exec 列表参数
- 凭据加密：Fernet 加密存储，API 返回固定掩码
- Docker 安全：非root运行、read-only+cap-drop=ALL、镜像精确白名单、并发信号量
- 限流：三级(登录10/分、扫描20/分、通用200/分)
- 审计日志：POST/PUT/DELETE 全记录，按路径分级
- 前端守卫：路由级 JWT 过期检查
- Nginx 安全头：CSP/X-Frame-Options/X-Content-Type-Options/server_tokens off
- 配置安全：生产环境强制 SECRET_KEY>=32位、禁止默认值

### 技术栈
- 后端：Python 3.12 + FastAPI + SQLAlchemy + Celery
- 前端：Vue 3 + Element Plus + xterm.js
- 数据库：PostgreSQL 16 + Redis 7
- 扫描隔离：独立 Scan Runner + Docker SDK
- 部署：Docker Compose (6个服务)
