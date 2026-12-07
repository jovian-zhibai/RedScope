# RedScope 界面地图

> 给设计工具用的页面清单。含 30 个在路由里的页面 + 4 个死代码页面（见文末）。
> 不要只看截图 —— 每个页面的「状态」和「约束」才是设计时真正要照顾的。

## 技术栈

| | |
|---|---|
| 框架 | Vue 3 + Vite |
| 组件库 | Element Plus（已按需引入） |
| 图表 | ECharts |
| 状态 | Pinia |
| 路由 | vue-router 4，history 模式 |
| 布局 | 单一 Layout：`src/layouts/LayoutV2.vue`（左侧导航 + 顶栏 + 主内容 + 可展开终端） |
| 主题 | `src/assets/steel-intel.scss`，暗色工业风 |

## 全局框架（LayoutV2.vue，304 行）

所有页面都套在这个壳里，设计时这部分只需要改一次。

**结构**：左侧固定 sidebar（220px） + 右侧主内容区 + 底部可展开终端面板

**侧栏导航**（4 组 19 项，手写 router-link，不是数组驱动）：

| 分组 | 项目 |
|---|---|
| 作战 | 态势总览 `/v2`／扫描任务 `/v2/scanning`／漏洞管理 `/v2/vulns`／资产管理 `/v2/assets` |
| 工具 | 移动应用 `/v2/mobile-scan`／API 越权 `/v2/api-diff`／告警分析 `/v2/alert-triage`／日志分析 `/v2/log-analysis`／AI 暴露面 `/v2/ai-scan`／供应链检测 `/v2/cicd`／反弹 Shell `/v2/shell` |
| 管理 | 项目管理 `/v2/projects`／AI 助手 `/v2/ai`／漏洞情报 `/v2/knowledge`／工具引擎 `/v2/plugins`／靶场自检 `/v2/labs`／报告模板 `/report-templates` |
| 系统 | 系统设置 `/v2/settings` |

**顶栏**：面包屑（`REDSCOPE / 页面名`）、全局搜索（Ctrl+K）、三个服务状态灯（DB / REDIS / SCAN，每 5 秒轮询 `/health`）、最后同步时间、用户头像下拉。

**底部终端**：`Ctrl+~` 唤起，是一个可拖拽高度的面板，内含 `TerminalPanel` 组件（xterm.js）。

## 复用组件（4 个，不在 pages 里）

| 组件 | 行数 | 用途 |
|---|---|---|
| `components/TerminalPanel.vue` | 79 | 底部终端，xterm.js 实例，按 sessionId 切换 |
| `components/ScopeManager.vue` | 94 | 授权范围管理（include/exclude 规则列表 + 增删） |
| `components/NetworkTopology.vue` | 147 | 资产网络拓扑图（ECharts 关系图） |
| `components/ImportToProject.vue` | 88 | 把外部扫描结果导入到项目 |

## 接口约定（踩过的坑）

**必填字段** —— 后端用 pydantic 校验，缺字段返回 422 且会给逐字段提示：

| 接口 | 必填 |
|---|---|
| `POST /projects` | `name`、`mode`；`mode=combat` 时另需 `client_name`、`auth_start_date`、`auth_end_date` |
| `POST /projects/{id}/scope` | `rule_type`(include/exclude)、`target_type`(url/ip/cidr/domain)、`target_value` |
| `POST /projects/{id}/scans` | `task_name`、`targets`、`scan_strategy` |

**两种请求方式**：

- 普通 JSON 交互走 `api.get/post/...`（axios 实例，自动带 token、401 自动跳登录）
- **文件下载**（报告 docx、录制视频）走原生 `fetch` + `Authorization` 头，因为要拿到 blob 而非 JSON —— 这类操作在设计上要有「下载中」状态

## 全局状态规范（每个页面都要考虑）

1. **有数据** —— 正常渲染
2. **空** —— 说清「为什么空」和「下一步做什么」，带引导按钮；**不要**同时出现表格内置「暂无数据」和自定义空状态
3. **加载中** —— 列表用骨架屏/表格 loading；长操作（>30 秒）必须有文字提示说明大概多久
4. **失败** —— 显示后端返回的 `detail` 原文（它写的是人话），不要笼统写「操作失败」
5. **401** —— 自动清 token 跳登录页，不需要页面自己处理

## 通用交互规范

- 危险操作（删除、批量操作）必须二次确认
- 表单提交时按钮置 loading 并禁用，防重复提交
- 操作成功/失败都要有 toast，且带对象名（「XX 已启用」而不是「操作成功」）
- 长操作（扫描、自检、报告生成）要能看出还在跑，不能转圈转 3 分钟没字


---

# 核心流程

## 1. DashboardV2

**路由** `/v2`　**代码** `src/views/v2/DashboardV2.vue`（224 行）

**关键约束**：顶部有 DB / REDIS / SCAN 三个服务状态灯，每秒轮询；统计卡片必须过滤 deleted_at（软删的项目不能计入）

**接口**（4 个）：`GET /dashboard/summary`、`GET /health`、`GET /plugins`、`POST /projects/{projectId}/scans`

**表单字段**（3）：选择项目 / 扫描目标 / 扫描策略

**弹窗**：快速扫描

**按钮**：取消 / 开始扫描

## 2. Projects

**路由** `/v2/projects`　**代码** `src/views/Projects.vue`（238 行）

**关键约束**：新建表单 9 个字段，其中实战模式下「客户名称 / 授权开始 / 授权截止」三项必填，缺了返回 400 并把原因直接显示给用户；列表默认不显示已删除项目

**接口**（5 个）：`DELETE /projects/{id}`、`GET /projects`、`GET /templates`、`POST /projects`、`POST /templates/apply/{templateId}`

**表格列**（9）：项目名称 / 模式 / 客户 / 资产 / 漏洞 / 状态 / 授权截止 / 创建时间 / 操作

**表单字段**（8）：项目名称 / 项目模式 / 客户名称 / 授权开始 / 授权截止 / 描述 / 项目名称 / 客户名称

**弹窗**：新建项目 / 从模板创建项目

**按钮**：从模板创建 / 创建 / 创建项目 / 删除 / 取消 / 新建项目 / 进入 / 重试

## 3. ProjectDetail

**路由** `/v2/projects/:id`　**代码** `src/views/ProjectDetail.vue`（730 行）

**关键约束**：28 个接口，是全站最复杂的页面。多标签结构（资产/扫描/漏洞/作战/攻击链/手工测试/大模型测试），每个标签独立加载；报告生成是长操作（30-60 秒）

**接口**（28 个）：`GET /pipelines`、`GET /projects/{projectId}`、`GET /projects/{projectId}/attck-heatmap`、`GET /projects/{projectId}/export/archive`、`GET /projects/{projectId}/recordings`、`GET /projects/{projectId}/reports`、`GET /projects/{projectId}/reports/{reportId}/preview`、`GET /projects/{projectId}/risk-acceptances`…

**表格列**（22）：漏洞ID / 客户 / 接受人 / 原因 / 时间 / 报告名称 / 类型 / 格式 / 生成时间 / 操作

**表单字段**（5）：标题 / 命令列表 / 时长(秒) / 保存为 Playbook / Playbook 名称

**弹窗**：报告预览 / 保存终端录制 / 运行扫描流水线

**按钮**：AI 修复路线图 / AI 攻击链推导 / AI 生成总结 / OPSEC 预检 / 下载 / 下载 Word / 保存 / 保存录制

## 4. Assets

**路由** `/v2/projects/:id/assets`　**代码** `src/views/Assets.vue`（198 行）

**关键约束**：资产由扫描自动入库（httpx/whatweb/nmap），也可手动添加；存活状态用颜色区分

**接口**（5 个）：`DELETE /projects/{projectId}/assets/{id}`、`GET /projects/{projectId}/assets`、`GET /projects/{projectId}/assets/stats`、`POST /projects/{projectId}/assets`、`POST /projects/{projectId}/scans`

**表格列**（9）：主机 / 端口 / 应用 / 版本 / 服务 / 重要性 / 范围 / 存活 / 操作

**表单字段**（4）：类型 / 主机 / 端口 / 重要性

**弹窗**：添加资产

**按钮**：删除 / 取消 / 扫描 / 深度扫描 / 添加 / 添加资产 / 端口扫描

## 5. Scanning

**路由** `/v2/projects/:id/scanning`　**代码** `src/views/Scanning.vue`（299 行）

**关键约束**：创建扫描要选策略（标准/深度/快速），策略决定引擎列表；扫描进度靠轮询，单次扫描 2-5 分钟；限速四档可关（靶场/实验用 unlimited）

**接口**（6 个）：`GET /plugins`、`GET /projects/{projectId}/scans`、`GET /projects/{projectId}/scans/{id}/logs/{id}`、`GET /projects/{projectId}/scans/{id}`、`POST /projects/{projectId}/scans`、`POST /projects/{projectId}/scans/{scanId}/stop`

**表格列**（8）：任务名称 / 策略 / 引擎 / 状态 / 进度 / 目标/漏洞 / 创建时间 / 操作

**表单字段**（4）：任务名称 / 扫描策略 / 扫描引擎 / 目标

**弹窗**：新建扫描任务

**按钮**：停止 / 停止扫描 / 刷新 / 取消 / 开始扫描 / 新建扫描 / 查看发现的漏洞 → / 查看日志

## 6. Findings

**路由** `/v2/projects/:id/findings`　**代码** `src/views/Findings.vue`（536 行）

**关键约束**：15 个接口，全站第二复杂。支持按严重度/引擎/修复状态筛选；可标记误报；复测后已修复项从「修复建议」里消失

**接口**（15 个）：`DELETE /projects/{projectId}/findings/{id}/evidence/{id}`、`DELETE /projects/{projectId}/findings/{id}`、`GET /projects/{projectId}/findings`、`GET /projects/{projectId}/findings/{id}`、`GET /projects/{projectId}/findings/{id}`、`GET /projects/{projectId}/findings/stats`、`GET /projects/{projectId}/screenshots`、`POST /projects/{projectId}/ai-vuln-description`…

**表格列**（10）：漏洞名称 / 等级 / 类型 / 置信度 / CVSS / 综合风险 / 来源 / 修复状态 / 已验证 / 操作

**表单字段**（9）：客户名称 / 接受人 / 接受原因 / 漏洞名称 / 漏洞类型 / 严重程度 / 漏洞描述 / 复现步骤 / 修复建议

**弹窗**：客户风险接受 / 手动录入漏洞

**按钮**：AI 生成描述/修复建议 / 一键复测 / 上传截图 / 仍然存在 / 保存 / 修复中 / 删除 / 取消

## 7. Operations

**路由** `/v2/projects/:id/operations`　**代码** `src/views/Operations.vue`（280 行）

**关键约束**：13 个接口 27 列 22 个表单项，作战记录 + 凭据 + 时间线

**接口**（13 个）：`GET /projects/{projectId}/ops/cleanup`、`GET /projects/{projectId}/ops/credentials`、`GET /projects/{projectId}/ops/hosts`、`GET /projects/{projectId}/ops/loots`、`GET /projects/{projectId}/ops/proxy`、`GET /projects/{projectId}/ops/proxy/tunnel-helper`、`GET /projects/{projectId}/ops/timeline`、`POST /projects/{projectId}/ops/credentials`…

**表格列**（27）：名称 / 类型 / 地址 / 状态 / 延迟 / 可达网段 / 隧道工具 / 类型 / 用户名 / 密码/Hash

**表单字段**（22）：文件路径 / 描述 / 名称 / 类型 / 地址 / 端口 / 可达网段 / 隧道工具 / 类型 / 用户名

**弹窗**：记录上传文件 / 添加代理节点 / 添加凭据 / 添加已控主机 / 记录战果

**按钮**：取消 / 添加 / 添加主机 / 添加凭据 / 添加节点 / 生成命令 / 记录 / 记录战果


---

# 全局数据

## 8. AssetsGlobal

**路由** `/v2/assets`　**代码** `src/views/AssetsGlobal.vue`（73 行）

**关键约束**：全局资产视图（跨项目）；空状态带引导按钮「去项目管理」

**接口**（1 个）：`GET /global/assets`

**表格列**（7）：项目 / 主机 / 端口 / 应用 / 服务 / 重要性 / 存活

**按钮**：去项目管理

## 9. ScansGlobal

**路由** `/v2/scanning`　**代码** `src/views/ScansGlobal.vue`（78 行）

**关键约束**：全局扫描任务视图；空状态说明「扫描要在项目里发起：先建项目 → 配授权范围 → 选引擎」

**接口**（1 个）：`GET /global/scans`

**表格列**（8）：项目 / 任务 / 策略 / 引擎 / 状态 / 进度 / 目标/漏洞 / 创建时间

**按钮**：刷新 / 去项目管理

## 10. VulnsGlobal

**路由** `/v2/vulns`　**代码** `src/views/VulnsGlobal.vue`（89 行）

**关键约束**：全局漏洞视图；空状态用 el-table 的 #empty 插槽（不要外面再挂 el-empty，会重复）

**接口**（1 个）：`GET /global/findings`

**表格列**（7）：项目 / 漏洞名称 / 等级 / 类型 / 来源 / 修复状态 / 发现时间


---

# 专项检测

## 11. AIScan

**路由** `/v2/ai-scan`　**代码** `src/views/AIScan.vue`（138 行）

**关键约束**：扫 AI 应用/大模型接口的暴露面；结果按暴露类型分组显示

**接口**（2 个）：`GET /tools/ai-scan/signatures`、`POST /tools/ai-scan`

**表格列**（9）：级别 / 服务 / 地址 / 证据 / 下一步 / 服务 / 端口 / 级别 / 风险

**表单字段**（2）：目标 / 并发

**按钮**：复制为报告表格 / 开始探测

## 12. AlertTriage

**路由** `/v2/alert-triage`　**代码** `src/views/AlertTriage.vue`（215 行）

**关键约束**：15 列表格。把告警归因、映射到 ATT&CK 战术；配合规则引擎，未配 AI key 也能出结论

**接口**（2 个）：`GET /tools/alert/rules`、`POST /tools/alert/triage`

**表格列**（15）：级别 / 规则 / 源 IP / 次数 / 命中信号 / 样本内容 / 规则 / 源 IP / 次数 / 判定依据

**表单字段**（3）：告警文件 / 格式 / 内容

**按钮**：填个示例 / 开始分析 / 识别规则 / 选择文件

## 13. MobileScan

**路由** `/v2/mobile-scan`　**代码** `src/views/MobileScan.vue`（189 行）

**关键约束**：上传小程序包 / APK 做静态分析。接口超时 120 秒 —— 是长操作，必须有进度提示

**接口**（2 个）：`GET /tools/mobile-scan/rules`、`POST /tools/mobile-scan`

**表格列**（5）：级别 / 类型 / 命中内容 / 级别 / 类型

**按钮**：开始分析 / 检测规则

## 14. ApiDiff

**路由** `/v2/api-diff`　**代码** `src/views/ApiDiff.vue`（197 行）

**关键约束**：用高/低两个权限账号请求同一接口，对比响应差异判越权。没有第二个账号时无法工作，要在界面上说清

**接口**（1 个）：`POST /tools/api-diff`

**表格列**（5）：身份 / 状态码 / 长度 / 响应体指纹 / 响应预览

**表单字段**（3）：请求 / 公共 Header / 请求体

**弹窗**：bodyTitle

**按钮**：全文 / 开始对比

## 15. LogAnalysis

**路由** `/v2/log-analysis`　**代码** `src/views/LogAnalysis.vue`（214 行）

**关键约束**：粘贴日志或上传文件，检测攻击痕迹（SQL 注入、路径遍历、命令执行等特征）

**接口**（2 个）：`GET /tools/log/rules`、`POST /tools/log/analyze`

**表格列**（14）：级别 / IP / 命中 / 总请求 / 触发的规则 / 级别 / 时间 / IP / 规则 / 路径

**表单字段**（3）：日志文件 / 格式 / 日志内容

**弹窗**：原始日志行

**按钮**：填个示例 / 复制为报告表格 / 开始分析 / 查看 / 规则清单 / 选择文件

## 16. CicdAudit

**路由** `/v2/cicd`　**代码** `src/views/CicdAudit.vue`（133 行）

**关键约束**：粘贴 CI/CD 配置 YAML，检测供应链风险（明文凭据、不可信 action、过度权限）

**接口**（2 个）：`GET /tools/cicd/rules`、`POST /tools/cicd/audit`

**表格列**（3）：级别 / 规则 / 说明

**表单字段**（2）：文件名 / 工作流内容

**按钮**：填个示例 / 开始审计 / 规则清单

## 17. Baseline

**路由** `/v2/baseline`　**代码** `src/views/Baseline.vue`（169 行）

**关键约束**：等保三级基线检查，需要目标主机 + SSH 端口 + 认证方式（密码或密钥）

**接口**（4 个）：`GET /baseline/baselines`、`GET /baseline/baselines/{id}`、`POST /baseline/baselines/{id}/run`、`POST /baseline/baselines/evaluate`

**表格列**（14）：检查项 / 执行命令 / 期望 / 实际输出 / 检查项 / 分类 / 结果 / 等级 / 详情 / 编号

**表单字段**（5）：目标主机 / SSH 端口 / 认证方式 / 用户名 / 密码

**弹窗**：`执行基线检查 — ${runName}` / detailName

**按钮**：取消 / 开始检查 / 执行检查 / 提交评估 / 查看详情


---

# 测试与验证

## 18. ManualTesting

**路由** `/v2/projects/:id/testing`　**代码** `src/views/ManualTesting.vue`（285 行）

**关键约束**：13 个接口 16 列，手工测试清单 + payload 库 + 任务分工

**接口**（13 个）：`DELETE /testing/payloads/{id}`、`GET /testing/assignments`、`GET /testing/checklists`、`GET /testing/checklists/{id}`、`GET /testing/checklists/{id}/results`、`GET /testing/notes`、`GET /testing/payloads`、`POST /testing/assignments?project_id={id}`…

**表格列**（16）：状态 / 测试项 / 分类 / 测试方法 / 等级 / 操作 / 名称 / 分类 / Payload / 适用场景

**表单字段**（6）：名称 / 分类 / Payload / 适用场景 / 模块 / 负责人

**弹窗**：添加 Payload / 分配任务

**按钮**：N/A / 保存 / 分配 / 分配任务 / 初始化内置清单 / 删除 / 取消 / 复制

## 19. AttackChain

**路由** `/v2/projects/:id/attack-chain`　**代码** `src/views/AttackChain.vue`（275 行）

**关键约束**：把同一项目里分散的漏洞按「侦察 → 初始访问 → 提权 → 横向」串成链；可让 AI 生成，也可手工编辑

**接口**（2 个）：`GET /projects/{projectId}/attack-chains`、`POST /projects/{projectId}/ai/build-attack-chain`

## 20. LLMTest

**路由** `/v2/projects/:id/llm-test`　**代码** `src/views/LLMTest.vue`（75 行）

**关键约束**：测大模型本身的安全性（提示注入、越狱、敏感信息泄露）

**接口**（1 个）：`POST /projects/{projectId}/llm-security-test`

**表格列**（5）：测试项 / 分类 / 结果 / 风险 / 详情

**表单字段**（3）：目标 URL / API Key / 自定义头

## 21. Labs

**路由** `/v2/labs`　**代码** `src/views/Labs.vue`（216 行）

**关键约束**：3 个内置靶场，每个可「启动/停止/自检」。自检 = 起容器 + 真扫一轮，耗时 2-5 分钟，必须有进度提示（否则用户以为卡死）。自检完自动清理容器，返回 cleanup 状态

**接口**（4 个）：`GET /labs`、`POST /labs/{labName}/down`、`POST /labs/{labName}/up`、`POST /labs/{labName}/verify`

**按钮**：停止 / 刷新状态 / 启动


---

# 配置与工具

## 22. Plugins

**路由** `/v2/plugins`　**代码** `src/views/Plugins.vue`（170 行）

**关键约束**：16 个插件（15 启用，afrog 默认关）。开关必须幂等（传 enabled 精确设置，不是翻转），每次切换要有成功/失败提示

**接口**（6 个）：`GET /plugins`、`GET /plugins/export`、`POST /plugins/custom`、`POST /plugins/import`、`POST /plugins/reload`、`PUT /plugins/{pluginName}/toggle`

**表格列**（7）：工具名称 / 版本 / 描述 / 分类 / Docker镜像 / 代理 / 启用

**表单字段**（12）：工具名称 / 显示名称 / 描述 / 分类 / 运行模式 / Docker 镜像 / 本地路径 / 执行命令 / 输出格式 / 输出路径

**弹窗**：添加自定义工具

**按钮**：取消 / 导入 / 导出 / 添加工具 / 添加自定义工具 / 重新加载

## 23. Knowledge

**路由** `/v2/knowledge`　**代码** `src/views/Knowledge.vue`（128 行）

**关键约束**：漏洞知识库，支持手动添加和抓取 NVD/CNVD；修复建议从这里取

**接口**（4 个）：`GET /knowledge`、`POST /knowledge`、`POST /knowledge/fetch-cnvd`、`POST /knowledge/fetch-nvd`

**表格列**（7）：漏洞名称 / CVE / CNVD / 等级 / 影响软件 / 武器化 / PoC

**表单字段**（11）：漏洞名称 / CVE ID / CNVD ID / 严重程度 / 影响软件 / 影响厂商 / 影响版本 / 漏洞类型 / 武器化阶段 / 描述

**弹窗**：手动添加漏洞情报

**按钮**：保存 / 取消 / 手动添加 / 抓取 CNVD / 抓取 NVD / 搜索

## 24. ReportTemplates

**路由** `/v2/report-templates`　**代码** `src/views/ReportTemplates.vue`（283 行）

**关键约束**：3 套内置模板（标准 9 章 / 快速 4 章 / 复测 4 章）。可新建自定义：封面（公司名/Logo/保密声明/主色调）+ 章节勾选与排序

**接口**（7 个）：`DELETE /report-templates/{id}`、`GET /report-templates`、`GET /report-templates/catalog`、`POST /report-templates`、`POST /report-templates/{id}/duplicate`、`POST /report-templates/upload-logo`、`PUT /report-templates/{id}`

**表格列**（5）：模板名称 / 类型 / 章节 / 说明 / 操作

**表单字段**（7）：名称 / 类型 / 说明 / 公司名 / Logo / 保密声明 / 主色调

**弹窗**：editing ? '编辑模板' : '新建模板'

**按钮**：保存 / 删除 / 刷新 / 取消 / 复制 / 新建模板 / 查看/编辑

## 25. Settings

**路由** `/v2/settings`　**代码** `src/views/Settings.vue`（273 行）

**关键约束**：20 个输入项，分系统/通知/用户/审计日志几块；「测试连通性」按钮验证通知配置是否真能发出

**接口**（9 个）：`GET /auth/audit-logs`、`GET /auth/me`、`GET /auth/settings/system`、`GET /auth/users`、`POST /auth/settings/test-llm`、`POST /auth/users`、`POST /notify/test`、`PUT /auth/settings/system`…

**表格列**（12）：用户名 / 显示名 / 角色 / 邮箱 / 状态 / 最后登录 / 操作 / 级别 / 用户ID / IP

**表单字段**（16）：API Key / API 地址 / 模型名称 / NVD API Key / Webhook URL / 通知渠道 / 最大并发扫描 / 单次最大目标数 / 环境 / 用户名

**弹窗**：创建用户

**按钮**：保存所有配置 / 创建 / 创建用户 / 刷新 / 发送测试 / 取消 / 测试连通性

## 26. Profile

**路由** `/v2/profile`　**代码** `src/views/Profile.vue`（63 行）

**关键约束**：只显示基本信息和改密码两件事，不要做成大杂烩

**接口**（3 个）：`GET /auth/me`、`POST /auth/change-password`、`PUT /auth/me`

**表单字段**（8）：用户名 / 角色 / 显示名 / 邮箱 / 手机 / 原密码 / 新密码 / 确认密码

**按钮**：保存 / 修改密码

## 27. ShellGenerator

**路由** `/v2/shell`　**代码** `src/views/ShellGenerator.vue`（185 行）

**关键约束**：反弹 Shell 命令生成，按语言/编码分类，一键复制

**接口**（3 个）：`GET /tools/listener`、`GET /tools/reverse-shell`、`GET /tools/reverse-shell/options`

**表单字段**（4）：回连 IP / 端口 / 类型 / 编码

**按钮**：复制

## 28. AIAssistant

**路由** `/v2/ai`　**代码** `src/views/AIAssistant.vue`（211 行）

**关键约束**：未配置 API key 时降级为规则引擎，仍能出总结和路线图

**接口**（5 个）：`GET /projects`、`POST /ai/chat`、`POST /ai/query`、`POST /projects/{projectId}/ai/attack-path`、`POST /projects/{projectId}/ai/recommend-scan`

**按钮**：发送 / 推导攻击路径 / 查询 / 清空对话 / 获取推荐


---

# 壳与异常

## 29. LoginV2

**路由** `/v2/login`　**代码** `src/views/v2/LoginV2.vue`（62 行）

**关键约束**：仅用户名密码；登录失败要有明确提示；token 过期后任何接口返回 401 会自动跳这里

**接口**（1 个）：`POST /auth/login`

**按钮**：登录

## 30. NotFound

**路由** （404 兜底）　**代码** `src/views/v2/NotFound.vue`（70 行）


## 项目详情页的 10 个 tab

RedScope 最复杂的页面，730 行代码，28 个接口。不是一堆表格堆在一起，
而是 10 个独立 tab，每个 tab 自己加载数据、自己处理空状态：

| tab | name | 内容 |
|---|---|---|
| 资产 | assets | 项目内资产列表 + 导入入口（CSV/Nessus，走 el-upload 系统文件框） |
| 扫描 | scanning | 该项目的扫描任务 |
| 攻击链 | attack-chain | 漏洞串联视图 |
| 漏洞 | findings | 项目内漏洞 |
| 报告 | reports | 报告列表 + 生成 + 预览 + 下载 |
| 工作Session | sessions | 渗透过程记录 |
| 作战 & 测试 | operations / testing | 作战记录 + 手工测试 |
| ATT&CK | — | 战术热力图 |
| 边界 | scope | `ScopeManager` 组件：include/exclude 规则 + 变更历史 |
| 网络拓扑 | topology | `NetworkTopology` 组件 |

**设计要点**：10 个 tab 横排会挤，需要想清楚是折叠、分组还是二级导航。

---

# 后端有、前端还没接入的功能（11 个）

用 OpenAPI 的 178 个接口对比前端实际调用，差集里逐个核实出来的。
**这些功能后端已经实现并能用，但界面上没有入口 —— 用户根本不知道有。**

设计时必须知道这些，否则做出来的界面还是缺它们。

## ✅ 已补（2026-12-07）

| 功能 | 接口 | 补在哪 |
|---|---|---|
| **凭据复用检测** | `POST /projects/{id}/ops/credentials/{cid}/check-reuse` | Operations → 凭据管理，每行「检查复用」按钮，弹窗显示复用主机 + 处置建议。**实测**：造两条同口令凭据，检出 `reuse_count:1` |
| **复测队列** | `GET /projects/{id}/findings/retest/queue` | Findings 工具栏「复测队列」按钮，弹窗列出待复测 + 仍存在，标「去复测」。**实测**：1 条待复测正常显示 |
| **批量标记复测** | `POST /projects/{id}/findings/retest/batch-mark` | Findings 多选后出现「批量标记待复测 (N)」按钮。**后端实测**：`{"status":"ok","marked":1}` |

### 更正：截图查看不是缺口

前端在 ProjectDetail 里已经用 `<img :src="s.view_url">` 显示缩略图 +
点击 `previewScreenshot()` 放大。`view_url` 是后端返回的完整签名 URL，
不是前端拼路径 —— 我第一遍做差集时误判了。

## ⏳ 待补（建议交给设计一起规划，需要新页面/新入口）

| 功能 | 接口 | 说明 |
|---|---|---|
| **TLS / 国密探针** | `POST /tools/tls-probe`、`GET /tools/tls-probe/oids` | 「探测目标 TLS 配置与证书算法，判断是否走国密」。2 个接口、完整的国密 OID 对照表，**没有任何页面入口**。这是差异化能力（政企客户要求国密改造） |
| **导入项目归档** | `POST /projects/{id}/import/archive` | 后端注释：「此前只有导出，恢复不回来」。现在能导出快照，但**没法恢复** |
| **API 越权规则** | `GET /tools/api-diff/rules` | 内置的越权检测规则清单，页面上看不到检了什么 |

## 可选（按需，可后台自动跑）

| 功能 | 接口 | 说明 |
|---|---|---|
| 代理路由查询 | `GET /projects/{id}/proxy-route` | 目标该走哪个代理，高级用法 |
| 漏洞关联资产 | `POST /projects/{id}/findings/link-assets` | 按 host 回填关联，可以做成后台自动跑 |
| 入库来源 | `GET /projects/{id}/findings/ingest/sources` | 支持哪些扫描器格式，技术性信息 |
| 用户注册 | `POST /auth/register` | 单管理员场景不需要；多人协作才用 |

## 给设计的建议

1. **凭据复用检测**放在作战记录（Operations）的凭据列表里，每行一个「检查复用」按钮，结果直接在行内展开（哪个口令出现在哪几台机器）。
2. **复测队列**建议独立成一个 tab 或页面 —— 它是「客户说修完了 → 我们逐条验证」的主流程，不是筛选器能替代的。
3. **TLS/国密探针**适合放「工具」组（现在有 7 个工具），输入域名就出证书算法、是否国密。
4. **截图查看**应该在漏洞详情里能点开大图，而不是只有缩略图列表。

---

# 死代码（不在路由里，建议删除，不需要设计）

| 文件 | 行数 | 说明 |
|---|---|---|
| `src/views/Notifications.vue` | 89 | 通知设置已合并进 Settings.vue |
| `src/views/Placeholder.vue` | 61 | 占位组件，无实际用途 |
| `src/views/TestingGlobal.vue` | 44 | 已由 ManualTesting 取代 |
| `src/views/Users.vue` | 46 | 用户管理已合并进 Settings.vue |

---

# 截图（51 张，1600px 宽）

## 分组

| 组 | 文件 | 说明 |
|---|---|---|
| A. 页面 · 暗色 · 空数据 | `01`–`20` | 数据库清空后截的。**空状态是设计难点**，正好看这些 |
| B. 页面 · 暗色 · 有数据 | `21`–`28` | 1 个项目 / 1 个资产 / 1 条漏洞，真扫 DVWA 出来的 |
| C. 亮色主题 | `L1`–`L6` | 代码支持切换（顶栏 ☀/☽），但亮色明显弱于暗色 |
| D. 弹窗 | `d01`–`d10` | 表单类弹窗 7 个 |
| E. 组件与异常页 | `c01`–`c07` | 终端 / 登录 / 404 / 拓扑 / 边界管理 / 攻击链 |
| F. 加载与错误态 | `s01`–`s04` | 慢网和请求失败的界面 |

## 加载与错误态（s01–s04）

这几张是用 `docker pause` 把后端冻住截的 —— 请求真的挂着，不是模拟。

| 文件 | 状态 |
|---|---|
| `s01-state-loading-projects` | 表格加载中（遮罩 + 转圈，**无文字提示**） |
| `s02-state-loading-assets` | 同上 |
| `s03-state-loading-vulns` | 同上 |
| `s04-state-error` | 30 秒超时后的错误态，显示中文「请求超时，后端服务没有响应」 |

**设计要点**：

1. **加载中只有转圈，没有文字** —— 用户不知道在等什么。长列表可以考虑骨架屏。
2. **错误态目前借用了空状态的版式** —— 红色文字 + 重试按钮，位置在表格中间。
   设计上应该和「真的没数据」有明显区分。
3. **22 个页面还没有 loading 变量** —— 请求期间是纯空白。这是设计要统一解决的。

## 这轮修掉的 UI bug（不在设计范围，但影响截图）

- 顶栏三个服务状态灯是**写死的 HTML**，永远是绿的 → 接真实 `/health`
- 5 个列表页**没有 v-loading**，请求期间空白
- 加载中**同时显示「还没有项目」** —— 用户以为数据丢了
- 请求失败显示 `timeout of 30000ms exceeded` → 统一翻成中文人话

## 全部文件

**A**：`01-dashboard`、`02-projects`、`03-scanning`、`04-vulns`、`05-assets`、`06-mobile-scan`、`07-api-diff`、`08-alert-triage`、`09-log-analysis`、`10-ai-scan`、`11-cicd`、`12-shell`、`13-ai`、`14-knowledge`、`15-plugins`、`16-labs`、`17-report-templates`、`18-settings`、`19-profile`、`20-baseline`

**B**：`21-project-detail`、`22-project-assets`、`23-project-scanning`、`24-project-findings`、`25-project-operations`、`26-project-attack-chain`、`27-project-testing`、`28-project-llm-test`

**C**：`L1-dashboard`、`L2-projects`、`L3-project-detail`、`L4-vulns`、`L5-plugins`、`L6-settings`

**D**：`d01-projects-new`、`d02-project-scan`、`d03-project-assets-add`、`d07-baseline-check`、`d08-knowledge-add`、`d09-plugins-add`、`d10-templates-new`

**E**：`c01-terminal-panel`、`c02-login`、`c03-not-found`、`c05-network-topology`、`c06-scope-manager`、`c07-attack-chain-tab`

**F**：`s01-state-loading-projects`、`s02-state-loading-assets`、`s03-state-loading-vulns`、`s04-state-error`
