# 接口 × 页面 对照表

> 由 `python3 scripts/check_api_coverage.py --markdown docs/api-page-matrix.md` 生成，
> 不要手改。前端的调用点是从源码里抽出来的：`api.*()`、`fetch()`、上传组件 `:action`、下载包装。

后端共 **178** 条接口，前端有入口 **174** 条，
运维/后端下发 **4** 条，缺口 **0** 条。

## (未分组)（9）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/health` | — | 运维/后端下发：容器/编排 healthcheck 用的别名，和 /api/v1/health 同一个处理函数 |
| `GET` | `/api/search` | — | 运维/后端下发：兼容旧调用方的别名，前端统一走 /api/v1/search |
| `GET` | `/api/v1/dashboard/summary` | frontend/src/views/v2/DashboardV2.vue、frontend/src/layouts/LayoutV2.vue | ✓ |
| `GET` | `/api/v1/global/assets` | frontend/src/views/AssetsGlobal.vue | ✓ |
| `GET` | `/api/v1/global/findings` | frontend/src/views/v2/DashboardV2.vue、frontend/src/views/VulnsGlobal.vue | ✓ |
| `GET` | `/api/v1/global/scans` | frontend/src/views/ScansGlobal.vue | ✓ |
| `GET` | `/api/v1/health` | frontend/src/views/v2/DashboardV2.vue、frontend/src/layouts/LayoutV2.vue | ✓ |
| `GET` | `/api/v1/search` | frontend/src/components/CommandPalette.vue | ✓ |
| `GET` | `/metrics` | — | 运维/后端下发：Prometheus 抓取端点，人类不该在界面上看这个 |

## AI 暴露面（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/tools/ai-scan` | frontend/src/views/AIScan.vue | ✓ |
| `GET` | `/api/v1/tools/ai-scan/signatures` | frontend/src/views/AIScan.vue | ✓ |

## API 业务逻辑（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/tools/api-diff` | frontend/src/views/ApiDiff.vue | ✓ |
| `GET` | `/api/v1/tools/api-diff/rules` | frontend/src/views/ApiDiff.vue | ✓ |

## TLS 国密（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/tools/tls-probe` | frontend/src/views/Baseline.vue | ✓ |
| `GET` | `/api/v1/tools/tls-probe/oids` | frontend/src/views/Baseline.vue | ✓ |

## 作战管理（16）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects/{project_id}/ops/cleanup` | frontend/src/views/Operations.vue | ✓ |
| `PUT` | `/api/v1/projects/{project_id}/ops/cleanup/{item_id}/mark` | frontend/src/views/Operations.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/ops/credentials` | frontend/src/views/Operations.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/credentials` | frontend/src/views/Operations.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/credentials/{cred_id}/check-reuse` | frontend/src/views/Operations.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/ops/hosts` | frontend/src/views/Operations.vue、frontend/src/components/NetworkTopology.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/hosts` | frontend/src/views/Operations.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/hosts/{host_id}/upload-file` | frontend/src/views/Operations.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/ops/loots` | frontend/src/views/Operations.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/loots` | frontend/src/views/Operations.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/ops/proxy` | frontend/src/views/Operations.vue、frontend/src/components/NetworkTopology.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/proxy` | frontend/src/views/Operations.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/ops/proxy/tunnel-helper` | frontend/src/views/Operations.vue | ✓ |
| `DELETE` | `/api/v1/projects/{project_id}/ops/proxy/{node_id}` | frontend/src/views/Operations.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/ops/timeline` | frontend/src/views/Operations.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ops/timeline` | frontend/src/views/Operations.vue | ✓ |

## 供应链检测（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/tools/cicd/audit` | frontend/src/views/CicdAudit.vue | ✓ |
| `GET` | `/api/v1/tools/cicd/rules` | frontend/src/views/CicdAudit.vue | ✓ |

## 告警分析（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/tools/alert/rules` | frontend/src/views/AlertTriage.vue | ✓ |
| `POST` | `/api/v1/tools/alert/triage` | frontend/src/views/AlertTriage.vue | ✓ |

## 基线合规（4）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/baseline/baselines` | frontend/src/views/Baseline.vue | ✓ |
| `POST` | `/api/v1/baseline/baselines/evaluate` | frontend/src/views/Baseline.vue | ✓ |
| `GET` | `/api/v1/baseline/baselines/{baseline_key}` | frontend/src/views/Baseline.vue | ✓ |
| `POST` | `/api/v1/baseline/baselines/{baseline_key}/run` | frontend/src/views/Baseline.vue | ✓ |

## 工作Session（16）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/playbooks` | frontend/src/views/Playbooks.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings/{finding_id}/accept-risk` | frontend/src/views/Findings.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/recordings` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/recordings` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/risk-acceptances` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/screenshots` | frontend/src/views/ProjectDetail.vue、frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/screenshots` | frontend/src/views/ProjectDetail.vue、frontend/src/views/Findings.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/screenshots/{screenshot_id}/view` | — | 运维/后端下发：view_url 由后端返回（带签名），前端只负责展示 |
| `GET` | `/api/v1/projects/{project_id}/sessions` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/sessions/start` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/sessions/{session_id}/activity` | frontend/src/stores/api.js | ✓ |
| `POST` | `/api/v1/projects/{project_id}/sessions/{session_id}/end` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/templates` | frontend/src/views/Projects.vue | ✓ |
| `POST` | `/api/v1/templates` | frontend/src/views/Projects.vue | ✓ |
| `POST` | `/api/v1/templates/apply/{template_id}` | frontend/src/views/Projects.vue | ✓ |
| `POST` | `/api/v1/templates/from-project/{project_id}` | frontend/src/views/ProjectDetail.vue | ✓ |

## 工具集（3）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/tools/listener` | frontend/src/views/ShellGenerator.vue | ✓ |
| `GET` | `/api/v1/tools/reverse-shell` | frontend/src/views/ShellGenerator.vue | ✓ |
| `GET` | `/api/v1/tools/reverse-shell/options` | frontend/src/views/ShellGenerator.vue | ✓ |

## 手工测试（13）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/testing/assignments` | frontend/src/views/ManualTesting.vue | ✓ |
| `POST` | `/api/v1/testing/assignments` | frontend/src/views/ManualTesting.vue | ✓ |
| `PUT` | `/api/v1/testing/assignments/{assignment_id}/complete` | frontend/src/views/ManualTesting.vue | ✓ |
| `GET` | `/api/v1/testing/checklists` | frontend/src/views/ManualTesting.vue | ✓ |
| `POST` | `/api/v1/testing/checklists/init-builtin` | frontend/src/views/ManualTesting.vue | ✓ |
| `GET` | `/api/v1/testing/checklists/{checklist_id}` | frontend/src/views/ManualTesting.vue | ✓ |
| `GET` | `/api/v1/testing/checklists/{checklist_id}/results` | frontend/src/views/ManualTesting.vue | ✓ |
| `POST` | `/api/v1/testing/checklists/{checklist_id}/results` | frontend/src/views/ManualTesting.vue | ✓ |
| `GET` | `/api/v1/testing/notes` | frontend/src/views/ManualTesting.vue | ✓ |
| `POST` | `/api/v1/testing/notes` | frontend/src/views/ManualTesting.vue | ✓ |
| `GET` | `/api/v1/testing/payloads` | frontend/src/views/ManualTesting.vue | ✓ |
| `POST` | `/api/v1/testing/payloads` | frontend/src/views/ManualTesting.vue | ✓ |
| `DELETE` | `/api/v1/testing/payloads/{payload_id}` | frontend/src/views/ManualTesting.vue | ✓ |

## 扫描任务（5）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects/{project_id}/scans` | frontend/src/views/Scanning.vue、frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/scans` | frontend/src/views/Scanning.vue、frontend/src/views/ProjectDetail.vue、frontend/src/views/Assets.vue、frontend/src/views/v2/DashboardV2.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/scans/{scan_id}` | frontend/src/views/Scanning.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/scans/{scan_id}/logs/{job_id}` | frontend/src/views/Scanning.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/scans/{scan_id}/stop` | frontend/src/views/Scanning.vue | ✓ |

## 报告模板（8）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/report-templates` | frontend/src/views/ReportTemplates.vue、frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/report-templates` | frontend/src/views/ReportTemplates.vue | ✓ |
| `GET` | `/api/v1/report-templates/catalog` | frontend/src/views/ReportTemplates.vue | ✓ |
| `POST` | `/api/v1/report-templates/upload-logo` | frontend/src/views/ReportTemplates.vue | ✓ |
| `DELETE` | `/api/v1/report-templates/{template_id}` | frontend/src/views/ReportTemplates.vue | ✓ |
| `GET` | `/api/v1/report-templates/{template_id}` | frontend/src/views/ReportTemplates.vue | ✓ |
| `PUT` | `/api/v1/report-templates/{template_id}` | frontend/src/views/ReportTemplates.vue | ✓ |
| `POST` | `/api/v1/report-templates/{template_id}/duplicate` | frontend/src/views/ReportTemplates.vue | ✓ |

## 报告生成（4）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects/{project_id}/reports` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/reports/generate` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/reports/{report_id}/download` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/reports/{report_id}/preview` | frontend/src/views/ProjectDetail.vue | ✓ |

## 插件管理（7）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/plugins` | frontend/src/views/Scanning.vue、frontend/src/views/v2/DashboardV2.vue、frontend/src/views/Plugins.vue | ✓ |
| `GET` | `/api/v1/plugins/categories` | frontend/src/views/Plugins.vue | ✓ |
| `POST` | `/api/v1/plugins/custom` | frontend/src/views/Plugins.vue | ✓ |
| `GET` | `/api/v1/plugins/export` | frontend/src/views/Plugins.vue | ✓ |
| `POST` | `/api/v1/plugins/import` | frontend/src/views/Plugins.vue | ✓ |
| `POST` | `/api/v1/plugins/reload` | frontend/src/views/Plugins.vue | ✓ |
| `PUT` | `/api/v1/plugins/{plugin_id}/toggle` | frontend/src/views/Plugins.vue | ✓ |

## 日志分析（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/tools/log/analyze` | frontend/src/views/LogAnalysis.vue | ✓ |
| `GET` | `/api/v1/tools/log/rules` | frontend/src/views/LogAnalysis.vue | ✓ |

## 核心能力（25）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/ai/chat` | frontend/src/views/AIAssistant.vue | ✓ |
| `POST` | `/api/v1/ai/query` | frontend/src/views/AIAssistant.vue | ✓ |
| `POST` | `/api/v1/notify/test` | frontend/src/views/Settings.vue | ✓ |
| `GET` | `/api/v1/pipelines` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ai-report-summary` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ai-vuln-description` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ai/attack-path` | frontend/src/views/AIAssistant.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ai/build-attack-chain` | frontend/src/views/ProjectDetail.vue、frontend/src/views/AttackChain.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ai/recommend-scan` | frontend/src/views/AIAssistant.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/ai/repair-roadmap` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/attack-chains` | frontend/src/views/AttackChain.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/attck-heatmap` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/auto-attck` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/dedup` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/export/archive` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/export/findings-csv` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/import/archive` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/import/csv-assets` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/import/nessus` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/llm-security-test` | frontend/src/views/LLMTest.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/match-vulns` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/opsec-check` | frontend/src/views/ProjectDetail.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/proxy-route` | frontend/src/components/NetworkTopology.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/run-pipeline` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/score-risks` | frontend/src/views/ProjectDetail.vue | ✓ |

## 漏洞情报（6）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/knowledge` | frontend/src/views/Knowledge.vue | ✓ |
| `POST` | `/api/v1/knowledge` | frontend/src/views/Knowledge.vue | ✓ |
| `POST` | `/api/v1/knowledge/fetch-cnvd` | frontend/src/views/Knowledge.vue | ✓ |
| `POST` | `/api/v1/knowledge/fetch-nvd` | frontend/src/views/Knowledge.vue | ✓ |
| `DELETE` | `/api/v1/knowledge/{knowledge_id}` | frontend/src/views/Knowledge.vue | ✓ |
| `GET` | `/api/v1/knowledge/{knowledge_id}` | frontend/src/views/Knowledge.vue | ✓ |

## 漏洞管理（13）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects/{project_id}/findings` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings/link-assets` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings/retest/batch-mark` | frontend/src/views/Findings.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/findings/retest/queue` | frontend/src/views/Findings.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/findings/stats` | frontend/src/views/ProjectDetail.vue、frontend/src/views/Findings.vue | ✓ |
| `DELETE` | `/api/v1/projects/{project_id}/findings/{finding_id}` | frontend/src/views/Findings.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/findings/{finding_id}` | frontend/src/views/Findings.vue | ✓ |
| `PUT` | `/api/v1/projects/{project_id}/findings/{finding_id}` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings/{finding_id}/evidence` | frontend/src/views/Findings.vue | ✓ |
| `DELETE` | `/api/v1/projects/{project_id}/findings/{finding_id}/evidence/{index}` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings/{finding_id}/rescan` | frontend/src/views/Findings.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/findings/{finding_id}/retest` | frontend/src/views/Findings.vue | ✓ |

## 移动应用（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/tools/mobile-scan` | frontend/src/views/MobileScan.vue | ✓ |
| `GET` | `/api/v1/tools/mobile-scan/rules` | frontend/src/views/MobileScan.vue | ✓ |

## 结果入库（2）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/projects/{project_id}/findings/ingest` | frontend/src/components/ImportToProject.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/findings/ingest/sources` | frontend/src/components/ImportToProject.vue | ✓ |

## 认证（14）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/auth/audit-logs` | frontend/src/views/Settings.vue | ✓ |
| `POST` | `/api/v1/auth/change-password` | frontend/src/views/Profile.vue | ✓ |
| `POST` | `/api/v1/auth/login` | frontend/src/views/v2/LoginV2.vue | ✓ |
| `GET` | `/api/v1/auth/me` | frontend/src/views/Profile.vue、frontend/src/views/Settings.vue | ✓ |
| `PUT` | `/api/v1/auth/me` | frontend/src/views/Profile.vue | ✓ |
| `POST` | `/api/v1/auth/projects/{project_id}/clone` | frontend/src/views/ProjectDetail.vue | ✓ |
| `POST` | `/api/v1/auth/register` | frontend/src/views/v2/LoginV2.vue | ✓ |
| `GET` | `/api/v1/auth/settings/system` | frontend/src/views/Settings.vue | ✓ |
| `PUT` | `/api/v1/auth/settings/system` | frontend/src/views/Settings.vue | ✓ |
| `POST` | `/api/v1/auth/settings/test-llm` | frontend/src/views/Settings.vue | ✓ |
| `GET` | `/api/v1/auth/users` | frontend/src/views/Settings.vue | ✓ |
| `POST` | `/api/v1/auth/users` | frontend/src/views/Settings.vue | ✓ |
| `DELETE` | `/api/v1/auth/users/{user_id}` | frontend/src/views/Settings.vue | ✓ |
| `PUT` | `/api/v1/auth/users/{user_id}` | frontend/src/views/Settings.vue | ✓ |

## 资产管理（5）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects/{project_id}/assets` | frontend/src/views/ProjectDetail.vue、frontend/src/views/Assets.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/assets` | frontend/src/views/Assets.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/assets/stats` | frontend/src/views/ProjectDetail.vue、frontend/src/views/Assets.vue | ✓ |
| `DELETE` | `/api/v1/projects/{project_id}/assets/{asset_id}` | frontend/src/views/Assets.vue | ✓ |
| `PUT` | `/api/v1/projects/{project_id}/assets/{asset_id}` | frontend/src/views/Assets.vue | ✓ |

## 边界管理（4）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects/{project_id}/scope` | frontend/src/components/ScopeManager.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/scope` | frontend/src/components/ScopeManager.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}/scope/changelog` | frontend/src/components/ScopeManager.vue | ✓ |
| `DELETE` | `/api/v1/projects/{project_id}/scope/{rule_id}` | frontend/src/components/ScopeManager.vue | ✓ |

## 靶场自检（4）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/labs` | frontend/src/views/Labs.vue | ✓ |
| `POST` | `/api/v1/labs/{lab_name}/down` | frontend/src/views/Labs.vue | ✓ |
| `POST` | `/api/v1/labs/{lab_name}/up` | frontend/src/views/Labs.vue | ✓ |
| `POST` | `/api/v1/labs/{lab_name}/verify` | frontend/src/views/Labs.vue | ✓ |

## 项目管理（6）

| 方法 | 路径 | 当前调用方 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/projects` | frontend/src/views/Projects.vue、frontend/src/components/ImportToProject.vue、frontend/src/views/AIAssistant.vue、frontend/src/views/Playbooks.vue | ✓ |
| `POST` | `/api/v1/projects` | frontend/src/views/Projects.vue、frontend/src/layouts/LayoutV2.vue | ✓ |
| `DELETE` | `/api/v1/projects/{project_id}` | frontend/src/views/Projects.vue | ✓ |
| `GET` | `/api/v1/projects/{project_id}` | frontend/src/views/ProjectDetail.vue、frontend/src/layouts/LayoutV2.vue | ✓ |
| `PUT` | `/api/v1/projects/{project_id}` | frontend/src/views/Projects.vue | ✓ |
| `POST` | `/api/v1/projects/{project_id}/emergency-stop` | frontend/src/views/ProjectDetail.vue | ✓ |

