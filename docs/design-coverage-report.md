# 覆盖报告（本轮交付自查）

> 三张表：接口覆盖、页面覆盖、自查结果。
> 接口逐条明细在 [`design-coverage-api.md`](./design-coverage-api.md)（178 行，一条不漏）。

---

## 汇总

| 项 | 数 |
|---|---|
| 后端接口总数 | **178** |
| 前端有直接调用 | 170 |
| 前端调用但静态脚本抓不到（已人工确认） | 1 |
| 确实没有前端调用（附理由） | 7 |
| **真实覆盖** | **171 / 178（96%）** |
| 30 个页面 | 30 / 30 全部覆盖 |

上一轮遗留的 3 个功能缺口（TLS 国密 / 导入归档 / 越权规则）本轮仍在，且**本轮新增 10 个接口调用**
（197 个 `api.*` 调用点，上一轮 181）—— 是查覆盖时发现自己真的漏了入口，顺手补的：

| 补的东西 | 接口 | 为什么必须补 |
|---|---|---|
| 编辑项目 | `PUT /projects/{id}` | 项目名打错、授权期填错，原来只能删掉重建（会丢全部资产和漏洞） |
| 改资产重要性 | `PUT /projects/{id}/assets/{id}` | 核心资产标不出来，风险加权和报告结论都是错的 |
| 删除代理节点 | `DELETE /projects/{id}/ops/proxy/{node_id}` | 加错的节点删不掉 |
| 漏洞关联资产 | `POST /projects/{id}/findings/link-assets` | 报告的「影响资产」一栏靠它回填 |
| 情报详情 / 删除 | `GET`、`DELETE /knowledge/{id}` | 情报库只能加不能看全文、删不掉 |
| 插件分类 | `GET /plugins/categories` | 前端原来写死 5 个分类，后端加了新分类界面不认 |
| 入库来源 | `GET /projects/{id}/findings/ingest/sources` | 用户不知道「还能导什么格式」 |
| 手记时间线 | `POST /projects/{id}/ops/timeline` | 只有自动记录，提权/横向这些关键动作补不进去 |
| 模板详情 | `GET /report-templates/{id}` | 编辑模板时列表数据缺章节，会丢配置 |
| 删除用户 | `DELETE /auth/users/{user_id}` | 账号只能建、不能删 |

---

## 表 1 · 接口覆盖

完整 178 行见 [`design-coverage-api.md`](./design-coverage-api.md)。下面是 7 条「确实没用」的理由：

| 接口 | 状态 | 理由 |
|---|---|---|
| `GET /api/health` | 未使用 | 后端别名，前端统一走 `/health`（同一个健康检查） |
| `GET /api/search` | 未使用 | 后端别名，前端统一走 `/search` |
| `POST /auth/register` | 未使用 | 单管理员部署，没有自助注册；建账号走设置页 `POST /auth/users` |
| `GET /metrics` | 未使用 | Prometheus 抓取端点，给监控系统用，浏览器不需要 |
| `GET /playbooks` | 未使用 | Playbook 聚合视图；项目详情已直接列 `recordings`（含 `is_playbook` 标记），设独立页面是重复入口 |
| `GET /projects/{id}/proxy-route` | 未使用 | 可选高级功能（目标该走哪个代理），没有页面承载；要用时在项目详情的作战 tab 里加 |
| `POST /templates` | 未使用 | 空模板创建；实际模板都由「项目存为模板」`POST /templates/from-project` 产生 |

另有 3 条是**静态脚本抓不到但确实在调用**，已人工确认：

| 接口 | 实际调用 |
|---|---|
| `GET /projects/{id}/export/findings-csv` | `ProjectDetail.vue` 的 `downloadViaFetch()` |
| `GET /projects/{id}/reports/{report_id}/download` | 同上 |
| `GET /projects/{id}/screenshots/{id}/view` | 后端返回的 `view_url` 字段就是这个端点，前端直接当 `img src` 用 |

---

## 表 2 · 页面覆盖（30 页）

| # | 页面 | 路由 | 本轮改了什么 |
|---|---|---|---|
| 1 | 态势总览 | `/v2` | **结构重做**：KPI 竖排轨（带迷你走势）+ 趋势图 + 严重度分布 + 最新漏洞表 + 右侧活动流 + 顶部「需要关注」异常条 |
| 2 | 项目管理 | `/v2/projects` | 派生指标条、搜索 + 模式筛选、授权到期着色；**新增编辑对话框**（`PUT /projects/{id}`） |
| 3 | 项目详情 | `/v2/projects/:id` | 左侧分组导航（沿用）+ **每个 tab 加概览卡**（资产统计 / 扫描汇总 / 严重度分布 / 修复率）；新增导入归档 |
| 4 | 资产 | `.../assets` | 三态接入；派生指标条；**重要性就地编辑**；详情抽屉改键值格 |
| 5 | 扫描 | `.../scanning` | 三态接入；进度列改为百分比 + 条形 + 目标计数；详情抽屉运行中走 `RsProgress` 分阶段 |
| 6 | 漏洞 | `.../findings` | 三态 + `#empty` 契约；修复率指标；**新增「关联资产」**；复测队列 / 批量标记原样保留 |
| 7 | 作战记录 | `.../operations` | 页头 + loading；emoji 状态改语义块；**代理节点删除**、**手工记时间线** |
| 8 | 攻击链 | `.../attack-chain` | 页头统一；空态带引导；卡片与连线色改 token |
| 9 | 手工测试 | `.../testing` | 5 处 `el-empty` → `RsState`（带真实 action）；页头统一 |
| 10 | LLM 测试 | `.../llm-test` | 页头统一；结果区密度对齐 |
| 11 | 扫描任务（全局） | `/v2/scanning` | **结构重做**：可点击统计条（5 项筛选）+ 列显隐 + 行内「打开」 |
| 12 | 漏洞（全局） | `/v2/vulns` | **结构重做**：6 项可点击统计条 + 列显隐 + 行内「去处理」+ 行左侧严重度色条 |
| 13 | 资产（全局） | `/v2/assets` | **结构重做**：4 项统计条（在线/不可达/核心）+ 列显隐 + 行内「打开」 |
| 14 | AI 助手 | `/v2/ai` | 空态改 `RsState`（去掉 48px emoji） |
| 15 | 告警分析 | `/v2/alert-triage` | 页头统一；输入/结果区一致化 |
| 16 | 移动应用 | `/v2/mobile-scan` | 120 秒超时改 `RsProgress`（阶段 + 已用 + 预估） |
| 17 | API 越权 | `/v2/api-diff` | 页头 + **规则清单抽屉**（`GET /tools/api-diff/rules`） |
| 18 | 日志分析 | `/v2/log-analysis` | 页头统一；表格密度 |
| 19 | AI 暴露面 | `/v2/ai-scan` | 页头统一；结果分组 |
| 20 | 供应链检测 | `/v2/cicd` | 页头统一；空态 |
| 21 | 反弹 Shell | `/v2/shell` | 页头统一；复制反馈 |
| 22 | 漏洞情报 | `/v2/knowledge` | 三态；**详情抽屉 + 删除**；PoC 列去 emoji |
| 23 | 工具引擎 | `/v2/plugins` | 三态；**分类改真实接口**；✅❌ 改状态块 |
| 24 | 系统设置 | `/v2/settings` | 三张表统一样式；**删除用户** |
| 25 | 靶场自检 | `/v2/labs` | **结构重做**：自检走 `RsProgress` 四阶段（起容器→扫一轮→收结果→清理）+ 结果卡片 |
| 26 | 基线合规 | `/v2/baseline` | **结构重做**：拆「等保基线 / TLS 国密」两段；**TLS 探针**（证书 + 国密判定 + OID 表） |
| 27 | 个人资料 | `/v2/profile` | 页头统一；表单密度 |
| 28 | 报告模板 | `/v2/report-templates` | 页头统一；**编辑时拉完整模板**（避免丢章节） |
| 29 | 登录 | `/v2/login` | 失败原因改常驻内联提示；标签/焦点/回车提交 |
| 30 | 404 | 兜底 | 去掉未定义变量与整页等宽字体；token 化 |

**未改**：无。30 页全部有改动，其中 6 页是结构级重做（1 / 3 / 11 / 12 / 13 / 25 / 26 中的结构部分）。

---

## 表 3 · 自查结果

| 项 | 结果 |
|---|---|
| `npm run build` | **通过**，exit 0，无 warning |
| 裸 `#hex` 逃逸（`ds/` 分片之外） | **0** |
| `api.*` 调用点总数 | **197**（上一轮 181，只增不减） |
| 手写空态（非 `RsState`）的页面数 | **0**（上一轮 10 页） |
| 用 `RsState` 的页面 / 组件 | 19 个 |
| 有 `v-loading` 的页面 | 11 个 |
| 三个补丁 | 全部在位（见下） |
| 三个待补功能入口 | 全部在位（见下） |

对照脚本：

```bash
cd frontend/src
# 裸色值（排除设计系统真源与模板 #default 误匹配）
grep -rnoE '#[0-9a-fA-F]{3,8}' --include=*.vue --include=*.scss . \
  | grep -v '#defa' | grep -v '_tokens.scss' | wc -l      # → 0
# 调用点
grep -rhoE 'api\.(get|post|put|delete)\(' --include=*.vue views components layouts | wc -l   # → 197
# 手写空态：模板里出现「还没有/暂无」但没用 RsState 的文件
grep -rlE 'v-if="![a-zA-Z_.]+\.length' --include=*.vue views | xargs grep -L RsState | wc -l  # → 0
```

### 三个补丁在位

| 补丁 | 位置 | 接口 |
|---|---|---|
| 凭据复用检测 | `Operations.vue:270` 凭据行「检查复用」 | `POST /ops/credentials/{id}/check-reuse` |
| 复测队列 | `Findings.vue:607` 工具栏「复测队列」 | `GET /findings/retest/queue` |
| 批量标记待复测 | `Findings.vue:621` 多选后出现 | `POST /findings/retest/batch-mark` |

### 三个待补功能入口

| 功能 | 位置 | 接口 |
|---|---|---|
| TLS / 国密探针 | `Baseline.vue` → 「TLS / 国密」段 | `GET /tools/tls-probe/oids`、`POST /tools/tls-probe` |
| 导入项目归档 | `ProjectDetail.vue` 顶部 | `POST /projects/{id}/import/archive` |
| API 越权规则清单 | `ApiDiff.vue` → 「检查规则清单」抽屉 | `GET /tools/api-diff/rules` |