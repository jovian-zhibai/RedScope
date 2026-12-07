# RedScope

**红队攻防平台** —— 从资产测绘到漏洞利用到报告交付，覆盖一次完整攻防项目的全流程。

蓝队工具（日志分析 / 告警分析 / 基线核查）在里面的作用不是「顺便做安全运维」，而是**让红队知道自己会怎么被发现**：不会读日志就不知道哪些动作留痕，不算基线就不知道对方哪些配置其实已经挡住了你。攻防是一枚硬币的两面。

> ⚠️ 本工具仅限**已获书面授权**的安全测试使用。未经授权对他人系统进行测试属违法行为。

📖 **不会用先看 [使用指南](docs/使用指南.md)** —— 按一次真实交付的流程走：建项目 → 配授权 → 配凭据 → 扫描 → 看结果 → 出报告 → 复测。

---

## 它能干什么

八个工具，每个都对应安服现场一个具体动作：

| 工具 | 解决什么问题 |
|---|---|
| **AI 应用暴露面** | Ollama / Langflow / Open WebUI / Qdrant / vLLM 这类 AI 服务默认不带认证，端口一开就裸奔。传统资产测绘的指纹库还没收录它们 |
| **CI/CD 供应链** | `pull_request_target` 检出 PR 代码、第三方 action 不锁 SHA、`${{ }}` 直接进 `run:` —— 2024 年以来的高发入口 |
| **日志分析** | 客户给一份 access.log，从里面找出注入、WebShell、扫描、爆破的痕迹 |
| **告警分析** | 客户给几千条 WAF/EDR 告警，判断哪些真要查、哪些可以关 |
| **API 业务逻辑越权** | BOLA / BFLA 任何 DAST 都测不出来，只能换身份对比返回差异 |
| **TLS / 国密识别** | 现场先确认目标是标准 TLS 还是国密通道，再决定带什么工具去 |
| **小程序 / APP** | 上传 APK 或 wxapkg，提 API 域名、硬编码密钥、权限、加固特征 |
| **反弹 Shell** | 18 种模板 + 监听命令，每条带「什么时候用它、会怎么失败」 |

### 闭环

```
扫（八个工具）→ 导入为漏洞（自动聚合 + 去重）
        → 贴取证（命令 + 输出）
        → 客户说改完了 → 批量标记待复测
        → 按队列逐条打 → 记录结论
        → 生成 Word 报告（漏洞详情 + 取证记录 + 整改复核表）
```

工具结果**按现场需要聚合**：5 条 SQL 注入日志 = 1 条漏洞（含 5 次命中的证据），不是 5 条。重复导入同一个扫描结果不会翻倍（按 `title + vuln_type` 去重）。

---

## 快速开始

前置：**Docker**（含 compose v2）。不需要本机装 Python 或 Node。

```bash
git clone https://github.com/jovian-zhibai/RedScope.git
cd RedScope
bash scripts/install.sh
```

`install.sh` 会依次做七件事：部署前体检 → 生成随机密钥 → 构建四个镜像 →
探测 docker.sock GID → 起服务 → 准备 nuclei 模板 → 冒烟自检（33 项）。

跑完会打印登录信息，打开 **http://127.0.0.1:3000** 用 `admin` 登录。

**初始密码**在 `data/init-password`，**登录后立即修改**。

### 平台支持

源码不分架构，`install.sh` 按本机架构自动构建。

| 平台 | 状态 | 说明 |
|---|---|---|
| macOS Apple Silicon（M1~M4） | ✅ | 原生 arm64，开发主力环境 |
| macOS Intel | ✅ | 构建 amd64 |
| Linux x86_64 | ✅ | 已在 Ubuntu 22.04 / WSL2 验证 |
| Linux arm64 | ✅ | 已在 Kali ARM 验证 |
| **Windows** | ⚠️ 需 WSL2 | 在 WSL2 的 Ubuntu 里执行同样的命令，不用装 Desktop |

**Windows 具体做法**：

```powershell
# 在 PowerShell 里，先确认装好 WSL2 + Ubuntu
wsl --install -d Ubuntu-22.04
wsl
```

```bash
# 进入 WSL 后
sudo apt update && sudo apt install -y docker.io docker-compose-v2
sudo usermod -aG docker $USER && newgrp docker
git clone https://github.com/jovian-zhibai/RedScope.git
cd RedScope && bash scripts/install.sh
```

浏览器打开 `http://localhost:3000`（WSL2 会自动转发端口到 Windows）。

**离线部署**：`make bundle` 导出的镜像包**绑定架构**（arm64 的包不能在 x86 上 load）。
客户内网无外网时，必须在**目标架构的机器上**打包，或者只带源码过去用
`make pull-engines` 现场拉（需要能访问镜像仓库）。

> **构建网络**：pip / npm 默认走国内源（清华 / npmmirror），不需要配代理也能构建。
> 海外环境可以用 `--build-arg PIP_INDEX_URL=https://pypi.org/simple` 覆盖。
>
> **`DOCKER_BUILDKIT=0` 不是可选项。** 国内网络下 buildkit 拉基础镜像会走 IPv6
> 并超时，报 `failed to fetch anonymous token`。而 `docker compose up` **不检查
> 构建结果**，会照常用上一次的旧镜像启动——表现就是「代码改了没生效」。
> `install.sh` 和 Makefile 都已固定这个前缀。

### 手动部署（不走 install.sh）

```bash
cp .env.example .env
# 四个密钥必须改：DB_PASSWORD / REDIS_PASSWORD / SECRET_KEY / RUNNER_SECRET
DOCKER_BUILDKIT=0 docker compose up -d --build
```

注意 `docker-compose.yml` 里 `group_add` 读 `${DOCKER_GID}`，手动部署时要自己写：

```bash
echo "DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)" >> .env
```

不写的话 scan-runner 连不上 docker daemon，但 `/health` 照样返回 200 —— 扫描会静默全挂。

### 扫描引擎与镜像

16 个引擎，**只有实际拉得到、跑得通的才算数**。当前实测状态：

#### 内置引擎（不起容器，直接在后端进程里跑）

| 引擎 | 测什么 | 实测 |
|---|---|---|
| `param-fuzz` | SQL 注入 / XSS / 路径遍历 | ✅ DVWA 命中 6 条 |
| `authz-check` | 垂直 / 水平越权 | ✅ DVWA 命中 1 条，0 误报 |
| `web-attacks` | CSRF / 文件上传 / 弱口令 | ✅ 上传与弱口令各命中 1 条 |
| `ssrf-check` | SSRF（含云元数据读取） | ✅ 检出本机服务访问 |
| `tls-check` | 证书 / 协议版本 / 降级风险 | ✅ 自签名与域名不匹配可检出 |

内置引擎的好处：几百行 HTTP 逻辑，打镜像的启动开销比扫描本身还大。

#### 容器引擎

| 引擎 | 用途 | 镜像 | 实测 |
|---|---|---|---|
| nmap | 端口与服务识别 | `instrumentisto/nmap:7.95` | ✅ |
| httpx | HTTP 探活与指纹 | `projectdiscovery/httpx:v1.6.9` | ✅ |
| nuclei | 模板化漏洞扫描（含 644 个 OOB 模板） | `projectdiscovery/nuclei:v3.3.8` | ✅ |
| subfinder | 子域枚举 | `projectdiscovery/subfinder:v2.6.7` | ✅ |
| dirsearch | 目录与文件爆破 | `sec32/dirsearch:latest` | ✅ |
| whatweb | Web 指纹 | `secsi/whatweb:latest` | ✅ |
| wafw00f | WAF 识别 | `osodevops/wafw00f:latest` | ✅ |
| fscan | 内网综合扫描 | `ayasechan/fscan:latest` | ✅ |
| sqlmap | SQL 注入 | `parrotsec/sqlmap:latest` | ✅ 1.10.4 |
| ffuf | 目录 / 参数 Fuzz | `parrotsec/ffuf:latest` | ✅ |
| afrog | 漏洞扫描（与 nuclei 重叠） | — | ⚠️ 无官方镜像，默认禁用 |

**afrog 默认关闭**：官方只发 GitHub 二进制，`ghcr.io/zan8in/afrog` 拉取被拒。
能力上和 nuclei 高度重叠，nuclei 的模板库更全。要用就自建镜像再改 `image`。

镜像白名单在 `docker-compose.yml` 的 `ALLOWED_IMAGES` —— scan-runner 只肯执行名单内的仓库，防止有人借平台跑任意镜像。

### 测试

```bash
make test              # 全部（需要服务已启动）
make test-smoke        # 33 项冒烟
make test-engines      # 扫描引擎端到端
make test-reports      # 报告与四种格式导出
make test-scan-status  # 任务状态诚实性（成功/失败/超时/僵尸）
make test-knowledge    # 基线与知识库
```

`make test` 会先探测哪些扫描镜像在本机存在，缺镜像的引擎**明确跳过**而不是记成失败。


### 端口只绑本机

前端默认 `127.0.0.1:3000`。要从别的机器访问（联调、演示、从虚拟机打），临时改 `docker-compose.yml`：

```yaml
ports:
  - "3000:80"        # 原来是 "127.0.0.1:3000:80"
```

**用完改回来。** 平台里存着扫描能力和凭据，不该长期对外。

### 常用命令

```bash
docker compose ps                    # 状态
docker compose logs -f backend       # 跟后端日志
docker compose down                  # 停（保留数据）
docker compose down -v               # 停并清空数据库（谨慎）
```

### 界面

登录后访问 `/v2` —— 唯一界面，旧版已删除（访问 `/` 自动跳转）。

- **左侧导航四组**：作战 / 工具 / 管理 / 系统
- **命令面板**：顶栏 `Ctrl+K`（macOS `⌘K`）直接搜项目、漏洞、资产、情报，回车直达
- **主题**：顶栏右侧切换暗色 / 亮色，只影响当前这台机器
- **终端**：`Ctrl+\`` 唤起底部交互式 shell，按项目隔离
- **项目详情**：10 个 tab 改成左侧分组导航（侦察域 / 作战域 / 交付域），每个 tab 内按「概览 → 数据 → 操作」三段组织

界面已封版（`design/v3`），暗色四级明度台阶 + 亮色冷灰纸面，所有颜色走 CSS 变量，
没有硬编码色值。

---

## 报告模板

报告不是「跑完自动生成一份就完事」，交付物要能反复用、长得一致。

模板定义三件事：**章节顺序**（哪些章节、什么顺序、是否启用）、**封面**（公司名、logo、
保密声明）、**样式**（字体、主色）。内置三套：

| 模板 | 章节 | 适用 |
|---|---|---|
| 标准渗透测试报告 | 8 章 | 完整交付 |
| 快速交付报告 | 4 章 | 时间紧，只要结论 |
| 复测报告 | 4 章 | 整改后验证 |

内置模板禁改禁删，想定制就复制一份。管理入口：前端「报告模板」；生成报告时下拉选模板。

章节编号按**实际启用顺序**连续生成 —— 只留 3 章就是「一二三」，不会出现「一、三、七」。

封面支持 logo（png/jpg，200KB 内，做文件头校验）；页眉带公司名与报告名，页脚带保密声明
与页码（Word PAGE 域，翻页自动更新）。

## 部署与验收

```bash
make preflight     # 部署前体检：依赖/端口/配置/磁盘/镜像源
make install       # 一键装：体检 → 生成随机密钥 → 构建 → 起服务 → 冒烟
make test          # 全量功能测试
make test-concurrency   # 并发压测（5 路并发扫描）
```

`preflight` 会识别「端口被占用」是别家程序还是**本项目已部署的容器**，避免在已部署的
机器上重跑时误报。

`test-concurrency` 的判定不只是「没报错」：每个任务必须到达终态、资产必须落在自己项目
（防串号）、标 completed 就必须真有资产（防假成功）。

> **构建必须 `DOCKER_BUILDKIT=0`**：buildkit 在部分环境静默失败，镜像不重建却让人以为
> 「代码改了没生效」。`make build` 已内置该设置。

## 架构

```
浏览器 → 前端(Nginx:3000) → Backend(FastAPI:8000) → Scan Runner(:9090) → docker.sock
                                  ↕                        ↕
                             PostgreSQL / Redis       扫描容器（隔离执行）
                                  ↕
                              Celery Worker
```

**信任边界**：Backend 和 Celery Worker 都碰不到 Docker daemon，只有 Scan Runner 持有 `docker.sock`。Backend 被攻破不等于宿主机失陷。

**为什么这么设计**：平台自己要跑扫描工具（nmap / nuclei / sqlmap），这些二进制一旦有解析漏洞就是 RCE。把它们关进独立容器，主服务不持有高权限句柄。

---

## 测试

```bash
# 全栈起来之后
python3 scripts/e2e_smoke.py
```

33 项冒烟：登录 → 建项目 → 八个工具 → 结果入库 → 取证 → 复测 → 报告生成与内容核验。

CI 跑的是同一套（`.github/workflows/ci.yml`）：

| job | 内容 |
|---|---|
| **static** | `compileall` + 前端构建 + 专门 grep「pydantic 模型在默认参数处实例化」这个坑（语法合法，导入期才炸） |
| **e2e** | `docker compose build && up` → 等健康检查 → 跑 33 项冒烟 → 失败导全量日志 → 上传生成的 Word 报告 |

---

## 安全边界：哪些不做

这几条是有意为之，不是没做完：

| 不做 | 原因 |
|---|---|
| 取证不让后端代发请求 | 平台部署在客户内网，一个「代发 HTTP」的接口就是 SSRF 跳板。命令自己在终端跑，回执贴回来 |
| API 越权禁打云元数据 | `169.254.169.254`、`100.100.100.200`、回环地址一律拒绝代发 |
| 不自动封禁、不自动处置 | 误操作代价太大，一个人维护的项目不该有这个能力 |
| 不接 WAF / EDR 的 API | 要维护 N 个厂商适配器，个人项目撑不住。导出的 CSV / JSON 直接喂就行 |
| 国密只识别不解密 | 解密要写 MITM 代理接 GmSSL，是独立工程 |
| 小程序 / APP 只做静态 | 抓包要真机 + pinning 绕过 + Frida，都是本地工具链的事 |

### 已实现的安全措施

| 层面 | 措施 |
|---|---|
| 架构隔离 | Scan Runner 独立服务，Backend 零 Docker 导入 |
| 认证 | JWT，WebSocket 路径前缀校验 |
| 授权 | RBAC 四级角色（admin/leader/engineer/viewer）+ 项目归属校验 |
| 输入净化 | 目标白名单正则 + 危险字符黑名单，`subprocess_exec` 列表参数 |
| 数据加密 | 凭据/代理密码 PBKDF2 + Fernet 加密 |
| XXE 防护 | XML 解析使用安全 XMLParser |
| 扫描安全 | 镜像精确白名单，并发信号量 + 计数双重限制 |
| 配置安全 | 生产环境强制 `SECRET_KEY >= 32` 位，默认值直接拒绝启动 |
| 运行时 | 非 root 容器，`read-only` + `cap-drop=ALL`，三级限流 |
| 审计 | 操作落库（AuditLog），错误带 `error_id` 可追溯 |
| 网络 | Nginx HSTS + CSP + X-Frame-Options，端口默认绑 127.0.0.1 |
| 软删除 | Project / Asset / Finding 支持 `deleted_at`，统计自动排除 |
| 分页保护 | `page_size` 上限 100，防 OOM |

---

## 项目结构

```
RedScope/
├── backend/                        # Python 3.12 + FastAPI
│   ├── main.py                     # 入口，路由注册
│   ├── config.py                   # 配置 + 生产环境密钥强度校验
│   ├── database.py                 # 异步连接 + 首次启动建管理员
│   ├── database_sync.py            # 同步连接（Celery 共用，走 psycopg2）
│   ├── api/
│   │   ├── auth.py                 #   登录 / 用户管理
│   │   ├── projects.py             #   项目 CRUD
│   │   ├── findings.py             #   漏洞 + 取证 + 复测
│   │   ├── reports.py              #   报告生成与下载
│   │   ├── scan_ingest.py          #   工具结果 → 漏洞（闭环）
│   │   ├── ai_scan.py              #   AI 暴露面（18 指纹）
│   │   ├── cicd_audit.py           #   CI/CD 供应链（8 规则）
│   │   ├── log_analysis.py         #   日志分析（11 规则）
│   │   ├── alert_triage.py         #   告警分析（降噪排序）
│   │   ├── api_logic.py            #   API 越权对比
│   │   ├── tls_probe.py            #   TLS / 国密识别
│   │   ├── mobile_scan.py          #   APK / wxapkg 静态分析
│   │   └── tools.py                #   反弹 Shell（18 模板）
│   ├── core/
│   │   ├── rbac.py                 #   角色 + 项目归属
│   │   ├── report_generator.py     #   Word 报告（含整改复核表）
│   │   ├── baseline_scanner.py     #   4 套基线 + 自动判定
│   │   └── ssrf_filter.py          #   内网地址过滤
│   ├── models/                     # SQLAlchemy 模型
│   ├── tasks/                      # Celery（扫描、报告生成）
│   └── parsers/                    # 扫描工具输出解析器
├── scan-runner/                    # 唯一持有 docker.sock 的服务
├── frontend/                       # Vue 3 + Element Plus
│   └── src/views/                  # V1 + V2 两套界面
├── plugins/builtin/                # 预置扫描工具插件（YAML）
├── pipelines/                      # 扫描流水线预设
├── docker/
│   ├── Dockerfile.backend          # 多阶段构建，非 root
│   ├── Dockerfile.scanner          # 非 root
│   └── nginx.conf                  # HSTS + CSP + 反代（resolver + $request_uri）
├── scripts/
│   ├── e2e_smoke.py                # 33 项冒烟（CI 与本地通用）
│   ├── backup.sh                   # PostgreSQL 备份（保留 30 份）
│   └── restore.sh                  # 恢复
├── .github/workflows/ci.yml        # static + e2e 两个 job
└── docker-compose.yml              # 6 个服务编排
```

## 技术栈

| 层面 | 技术 |
|---|---|
| 后端 | Python 3.12 + FastAPI + SQLAlchemy 2.0（async） |
| 数据库 | PostgreSQL 16（`Base.metadata.create_all` 建表，未用 alembic 迁移） |
| 缓存/队列 | Redis 7 + Celery |
| 前端 | Vue 3 + Element Plus + ECharts |
| 终端 | @xterm/xterm + WebSocket |
| 报告 | python-docx |
| 凭据加密 | cryptography（PBKDF2 + Fernet） |
| AI 能力 | DeepSeek / 通义千问 / 任意 OpenAI 兼容接口 |
| 可观测性 | Prometheus + 结构化日志 |
| 容器化 | Docker 多阶段构建 + Compose |

---

## 开发

```bash
# 后端语法检查
python3 -m compileall -q backend

# 前端构建
cd frontend && npm install && npm run build

# 改了后端代码要重建两个镜像——报告生成跑在 worker 里
docker compose build backend celery_worker
docker compose up -d --force-recreate --no-deps backend celery_worker
```

> 只重建 `backend` 不重建 `celery_worker` 是个常见坑：接口改了没生效、报告用的还是旧逻辑。

## 添加自定义扫描工具

在 `plugins/custom/` 下创建 YAML：

```yaml
plugin:
  name: my-tool
  display_name: "我的工具"
  category: vuln_scan
  docker:
    image: "my-tool:latest"
  inputs:
    - name: target
      type: string
      required: true
  command: "my-tool scan {target} -o /output/result.json"
  output:
    format: json
    path: "/output/result.json"
```

在工具管理页点「重新加载」即可用。新镜像需加进 `docker-compose.yml` 的 `ALLOWED_IMAGES` 白名单。

## 数据库备份

```bash
bash scripts/backup.sh ./backups                        # 备份（数据库 + 报告文件）
bash scripts/backup.sh --restore backups/redscope_xxx.sql.gz   # 恢复
```

备份会同时打包 `reports/` 目录 —— 只备数据库的话，恢复完客户要的 docx 还是拿不到。
最多保留最近 30 份，自动清理。

## 部署后自检

```bash
bash scripts/doctor.sh
```

查 9 项：容器状态 / API / scan-runner 的 docker 连接 / 表结构 / 业务索引 /
插件 / 引擎镜像 / 字典 / 磁盘 / 端口绑定。这套栈任何一环不通，表现都是
「能打开页面但扫不出结果」，光看 `docker ps` 全绿看不出来。

## 已知限制

这些是明确不做或当前做不到的，不是待修复的 bug：

- **误报率未在真实客户环境校准**。目前只在 DVWA 靶场和自建站点上验证过检出能力，
  没有在「不知道答案」的生产系统上统计过误报率。交付前建议逐条人工复核。
- **业务逻辑漏洞测不了**。水平/垂直越权有基础检测（基于页面相似度和敏感字段），
  但业务规则类（如「下单金额可改负数」「优惠券可叠加」）需要人工理解业务。
- **OOB 反连依赖公共 interactsh**（`oast.me`）。内网隔离环境没有出网时，
  盲注/盲 SSRF/盲命令执行这类需要反连的检测会失效。需要的话可自建 interactsh 服务。
- **限速保护的是客户系统，不是自己**。默认 `standard`（10 req/s），
  靶场/演示场景可切 `unlimited`。没有「按目标自动判断」——
  判断错了会打挂客户生产系统。
- **Windows / macOS 需要 Docker Desktop 或 OrbStack**，Linux 原生 Docker 可直接跑。
  不提供二进制分发包，`install.sh` 按本机架构构建。
- **跨架构镜像不能搬运**。arm64 机器 `docker save` 出来的镜像在 x86 上 `load` 会
  报 `content digest not found`（只导出了本机架构的层）。离线交付要么在目标架构上
  重新打包，要么只带源码过去现场 `docker pull`。

## API 文档

所有端点走 `/api/v1/` 前缀。Swagger：http://localhost:8000/docs

## License

Apache License 2.0 — 详见 [LICENSE](LICENSE)。