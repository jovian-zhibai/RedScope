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
