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
