# 接口 × 页面覆盖报告（本轮交付自查）

> 后端 178 个接口逐条核对。核对脚本同时抓 `api.*` / `fetch()` / `el-upload :action` / `downloadViaFetch` 四种调用形式 —— 只用 `api.*` 会漏掉文件下载和上传类接口。

## 汇总

| 项 | 数 |
|---|---|
| 后端接口总数 | 178 |
| 前端有直接调用 | 170 |
| 前端调用但脚本抓不到（已人工确认） | 1 |
| 确实没有前端调用（有理由） | 7 |
| **真实覆盖** | **171 / 178** |

## 表 1 · 接口覆盖（178 条逐条）

| # | 接口 | 调用方 | 状态 |
|---|---|---|---|
| 1 | `DELETE /auth/users/{user_id}` | views/Settings.vue | ✓ 保留 |
| 2 | `DELETE /knowledge/{knowledge_id}` | views/Knowledge.vue | ✓ 保留 |
| 3 | `DELETE /projects/{project_id}` | views/Projects.vue | ✓ 保留 |
| 4 | `DELETE /projects/{project_id}/assets/{asset_id}` | views/Assets.vue | ✓ 保留 |
| 5 | `DELETE /projects/{project_id}/findings/{finding_id}` | views/Findings.vue | ✓ 保留 |
| 6 | `DELETE /projects/{project_id}/findings/{finding_id}/evidence/{index}` | views/Findings.vue | ✓ 保留 |
| 7 | `DELETE /projects/{project_id}/ops/proxy/{node_id}` | views/Operations.vue | ✓ 保留 |
| 8 | `DELETE /projects/{project_id}/scope/{rule_id}` | components/ScopeManager.vue | ✓ 保留 |
| 9 | `DELETE /report-templates/{template_id}` | views/ReportTemplates.vue | ✓ 保留 |
| 10 | `DELETE /testing/payloads/{payload_id}` | views/ManualTesting.vue | ✓ 保留 |
| 11 | `GET /auth/audit-logs` | views/Settings.vue | ✓ 保留 |
| 12 | `GET /auth/me` | views/Profile.vue, views/Settings.vue | ✓ 保留 |
| 13 | `GET /auth/settings/system` | views/Settings.vue | ✓ 保留 |
| 14 | `GET /auth/users` | views/Settings.vue | ✓ 保留 |
| 15 | `GET /baseline/baselines` | views/Baseline.vue | ✓ 保留 |
| 16 | `GET /baseline/baselines/{baseline_key}` | views/Baseline.vue | ✓ 保留 |
| 17 | `GET /dashboard/summary` | layouts/LayoutV2.vue, views/v2/DashboardV2.vue | ✓ 保留 |
| 18 | `GET /global/assets` | views/AssetsGlobal.vue | ✓ 保留 |
| 19 | `GET /global/findings` | views/VulnsGlobal.vue, views/v2/DashboardV2.vue | ✓ 保留 |
| 20 | `GET /global/scans` | views/ScansGlobal.vue | ✓ 保留 |
| 21 | `GET /health` | layouts/LayoutV2.vue, views/v2/DashboardV2.vue | ✓ 保留 |
| 22 | `GET /knowledge` | views/Knowledge.vue | ✓ 保留 |
| 23 | `GET /knowledge/{knowledge_id}` | views/Knowledge.vue | ✓ 保留 |
| 24 | `GET /labs` | views/Labs.vue | ✓ 保留 |
| 25 | `GET /pipelines` | views/ProjectDetail.vue | ✓ 保留 |
| 26 | `GET /plugins` | views/Plugins.vue, views/Scanning.vue, views/v2/DashboardV2.vue | ✓ 保留 |
| 27 | `GET /plugins/categories` | views/Plugins.vue | ✓ 保留 |
| 28 | `GET /plugins/export` | views/Plugins.vue | ✓ 保留 |
| 29 | `GET /projects` | components/ImportToProject.vue, views/AIAssistant.vue, views/Projects.vue | ✓ 保留 |
| 30 | `GET /projects/{project_id}` | layouts/LayoutV2.vue, views/ProjectDetail.vue | ✓ 保留 |
| 31 | `GET /projects/{project_id}/assets` | views/Assets.vue, views/ProjectDetail.vue | ✓ 保留 |
| 32 | `GET /projects/{project_id}/assets/stats` | views/Assets.vue, views/ProjectDetail.vue | ✓ 保留 |
| 33 | `GET /projects/{project_id}/attack-chains` | views/AttackChain.vue | ✓ 保留 |
| 34 | `GET /projects/{project_id}/attck-heatmap` | views/ProjectDetail.vue | ✓ 保留 |
| 35 | `GET /projects/{project_id}/export/archive` | views/ProjectDetail.vue | ✓ 保留 |
| 36 | `GET /projects/{project_id}/export/findings-csv` | views/ProjectDetail.vue | ✓ 保留 |
| 37 | `GET /projects/{project_id}/findings` | views/Findings.vue | ✓ 保留 |
| 38 | `GET /projects/{project_id}/findings/ingest/sources` | components/ImportToProject.vue | ✓ 保留 |
| 39 | `GET /projects/{project_id}/findings/retest/queue` | views/Findings.vue | ✓ 保留 |
| 40 | `GET /projects/{project_id}/findings/stats` | views/Findings.vue, views/ProjectDetail.vue | ✓ 保留 |
| 41 | `GET /projects/{project_id}/findings/{finding_id}` | views/Findings.vue | ✓ 保留 |
| 42 | `GET /projects/{project_id}/ops/cleanup` | views/Operations.vue | ✓ 保留 |
| 43 | `GET /projects/{project_id}/ops/credentials` | views/Operations.vue | ✓ 保留 |
| 44 | `GET /projects/{project_id}/ops/hosts` | components/NetworkTopology.vue, views/Operations.vue | ✓ 保留 |
| 45 | `GET /projects/{project_id}/ops/loots` | views/Operations.vue | ✓ 保留 |
| 46 | `GET /projects/{project_id}/ops/proxy` | components/NetworkTopology.vue, views/Operations.vue | ✓ 保留 |
| 47 | `GET /projects/{project_id}/ops/proxy/tunnel-helper` | views/Operations.vue | ✓ 保留 |
| 48 | `GET /projects/{project_id}/ops/timeline` | views/Operations.vue | ✓ 保留 |
| 49 | `GET /projects/{project_id}/recordings` | views/ProjectDetail.vue | ✓ 保留 |
| 50 | `GET /projects/{project_id}/reports` | views/ProjectDetail.vue | ✓ 保留 |
| 51 | `GET /projects/{project_id}/reports/{report_id}/download` | views/ProjectDetail.vue | ✓ 保留 |
| 52 | `GET /projects/{project_id}/reports/{report_id}/preview` | views/ProjectDetail.vue | ✓ 保留 |
| 53 | `GET /projects/{project_id}/risk-acceptances` | views/ProjectDetail.vue | ✓ 保留 |
| 54 | `GET /projects/{project_id}/scans` | views/ProjectDetail.vue, views/Scanning.vue | ✓ 保留 |
| 55 | `GET /projects/{project_id}/scans/{scan_id}` | views/Scanning.vue | ✓ 保留 |
| 56 | `GET /projects/{project_id}/scans/{scan_id}/logs/{job_id}` | views/Scanning.vue | ✓ 保留 |
| 57 | `GET /projects/{project_id}/scope` | components/ScopeManager.vue | ✓ 保留 |
| 58 | `GET /projects/{project_id}/scope/changelog` | components/ScopeManager.vue | ✓ 保留 |
| 59 | `GET /projects/{project_id}/screenshots` | views/Findings.vue, views/ProjectDetail.vue | ✓ 保留 |
| 60 | `GET /projects/{project_id}/sessions` | views/ProjectDetail.vue | ✓ 保留 |
| 61 | `GET /report-templates` | views/ProjectDetail.vue, views/ReportTemplates.vue | ✓ 保留 |
| 62 | `GET /report-templates/catalog` | views/ReportTemplates.vue | ✓ 保留 |
| 63 | `GET /report-templates/{template_id}` | views/ReportTemplates.vue | ✓ 保留 |
| 64 | `GET /search` | layouts/LayoutV2.vue | ✓ 保留 |
| 65 | `GET /templates` | views/Projects.vue | ✓ 保留 |
| 66 | `GET /testing/assignments` | views/ManualTesting.vue | ✓ 保留 |
| 67 | `GET /testing/checklists` | views/ManualTesting.vue | ✓ 保留 |
| 68 | `GET /testing/checklists/{checklist_id}` | views/ManualTesting.vue | ✓ 保留 |
| 69 | `GET /testing/checklists/{checklist_id}/results` | views/ManualTesting.vue | ✓ 保留 |
| 70 | `GET /testing/notes` | views/ManualTesting.vue | ✓ 保留 |
| 71 | `GET /testing/payloads` | views/ManualTesting.vue | ✓ 保留 |
| 72 | `GET /tools/ai-scan/signatures` | views/AIScan.vue | ✓ 保留 |
| 73 | `GET /tools/alert/rules` | views/AlertTriage.vue | ✓ 保留 |
| 74 | `GET /tools/api-diff/rules` | views/ApiDiff.vue | ✓ 保留 |
| 75 | `GET /tools/cicd/rules` | views/CicdAudit.vue | ✓ 保留 |
| 76 | `GET /tools/listener` | views/ShellGenerator.vue | ✓ 保留 |
| 77 | `GET /tools/log/rules` | views/LogAnalysis.vue | ✓ 保留 |
| 78 | `GET /tools/mobile-scan/rules` | views/MobileScan.vue | ✓ 保留 |
| 79 | `GET /tools/reverse-shell` | views/ShellGenerator.vue | ✓ 保留 |
| 80 | `GET /tools/reverse-shell/options` | views/ShellGenerator.vue | ✓ 保留 |
| 81 | `GET /tools/tls-probe/oids` | views/Baseline.vue | ✓ 保留 |
| 82 | `POST /ai/chat` | views/AIAssistant.vue | ✓ 保留 |
| 83 | `POST /ai/query` | views/AIAssistant.vue | ✓ 保留 |
| 84 | `POST /auth/change-password` | views/Profile.vue | ✓ 保留 |
| 85 | `POST /auth/login` | views/v2/LoginV2.vue | ✓ 保留 |
| 86 | `POST /auth/projects/{project_id}/clone` | views/ProjectDetail.vue | ✓ 保留 |
| 87 | `POST /auth/settings/test-llm` | views/Settings.vue | ✓ 保留 |
| 88 | `POST /auth/users` | views/Settings.vue | ✓ 保留 |
| 89 | `POST /baseline/baselines/evaluate` | views/Baseline.vue | ✓ 保留 |
| 90 | `POST /baseline/baselines/{baseline_key}/run` | views/Baseline.vue | ✓ 保留 |
| 91 | `POST /knowledge` | views/Knowledge.vue | ✓ 保留 |
| 92 | `POST /knowledge/fetch-cnvd` | views/Knowledge.vue | ✓ 保留 |
| 93 | `POST /knowledge/fetch-nvd` | views/Knowledge.vue | ✓ 保留 |
| 94 | `POST /labs/{lab_name}/down` | views/Labs.vue | ✓ 保留 |
| 95 | `POST /labs/{lab_name}/up` | views/Labs.vue | ✓ 保留 |
| 96 | `POST /labs/{lab_name}/verify` | views/Labs.vue | ✓ 保留 |
| 97 | `POST /notify/test` | views/Settings.vue | ✓ 保留 |
| 98 | `POST /plugins/custom` | views/Plugins.vue | ✓ 保留 |
| 99 | `POST /plugins/import` | views/Plugins.vue | ✓ 保留 |
| 100 | `POST /plugins/reload` | views/Plugins.vue | ✓ 保留 |
| 101 | `POST /projects` | layouts/LayoutV2.vue, views/Projects.vue | ✓ 保留 |
| 102 | `POST /projects/{project_id}/ai-report-summary` | views/ProjectDetail.vue | ✓ 保留 |
| 103 | `POST /projects/{project_id}/ai-vuln-description` | views/Findings.vue | ✓ 保留 |
| 104 | `POST /projects/{project_id}/ai/attack-path` | views/AIAssistant.vue | ✓ 保留 |
| 105 | `POST /projects/{project_id}/ai/build-attack-chain` | views/AttackChain.vue, views/ProjectDetail.vue | ✓ 保留 |
| 106 | `POST /projects/{project_id}/ai/recommend-scan` | views/AIAssistant.vue | ✓ 保留 |
| 107 | `POST /projects/{project_id}/ai/repair-roadmap` | views/ProjectDetail.vue | ✓ 保留 |
| 108 | `POST /projects/{project_id}/assets` | views/Assets.vue | ✓ 保留 |
| 109 | `POST /projects/{project_id}/auto-attck` | views/ProjectDetail.vue | ✓ 保留 |
| 110 | `POST /projects/{project_id}/dedup` | views/ProjectDetail.vue | ✓ 保留 |
| 111 | `POST /projects/{project_id}/emergency-stop` | views/ProjectDetail.vue | ✓ 保留 |
| 112 | `POST /projects/{project_id}/findings` | views/Findings.vue | ✓ 保留 |
| 113 | `POST /projects/{project_id}/findings/ingest` | components/ImportToProject.vue | ✓ 保留 |
| 114 | `POST /projects/{project_id}/findings/link-assets` | views/Findings.vue | ✓ 保留 |
| 115 | `POST /projects/{project_id}/findings/retest/batch-mark` | views/Findings.vue | ✓ 保留 |
| 116 | `POST /projects/{project_id}/findings/{finding_id}/accept-risk` | views/Findings.vue | ✓ 保留 |
| 117 | `POST /projects/{project_id}/findings/{finding_id}/evidence` | views/Findings.vue | ✓ 保留 |
| 118 | `POST /projects/{project_id}/findings/{finding_id}/rescan` | views/Findings.vue | ✓ 保留 |
| 119 | `POST /projects/{project_id}/findings/{finding_id}/retest` | views/Findings.vue | ✓ 保留 |
| 120 | `POST /projects/{project_id}/import/archive` | views/ProjectDetail.vue | ✓ 保留 |
| 121 | `POST /projects/{project_id}/import/csv-assets` | views/ProjectDetail.vue | ✓ 保留 |
| 122 | `POST /projects/{project_id}/import/nessus` | views/ProjectDetail.vue | ✓ 保留 |
| 123 | `POST /projects/{project_id}/llm-security-test` | views/LLMTest.vue | ✓ 保留 |
| 124 | `POST /projects/{project_id}/match-vulns` | views/ProjectDetail.vue | ✓ 保留 |
| 125 | `POST /projects/{project_id}/ops/credentials` | views/Operations.vue | ✓ 保留 |
| 126 | `POST /projects/{project_id}/ops/credentials/{cred_id}/check-reuse` | views/Operations.vue | ✓ 保留 |
| 127 | `POST /projects/{project_id}/ops/hosts` | views/Operations.vue | ✓ 保留 |
| 128 | `POST /projects/{project_id}/ops/hosts/{host_id}/upload-file` | views/Operations.vue | ✓ 保留 |
| 129 | `POST /projects/{project_id}/ops/loots` | views/Operations.vue | ✓ 保留 |
| 130 | `POST /projects/{project_id}/ops/proxy` | views/Operations.vue | ✓ 保留 |
| 131 | `POST /projects/{project_id}/ops/timeline` | views/Operations.vue | ✓ 保留 |
| 132 | `POST /projects/{project_id}/opsec-check` | views/ProjectDetail.vue | ✓ 保留 |
| 133 | `POST /projects/{project_id}/recordings` | views/ProjectDetail.vue | ✓ 保留 |
| 134 | `POST /projects/{project_id}/reports/generate` | views/ProjectDetail.vue | ✓ 保留 |
| 135 | `POST /projects/{project_id}/run-pipeline` | views/ProjectDetail.vue | ✓ 保留 |
| 136 | `POST /projects/{project_id}/scans` | views/Assets.vue, views/ProjectDetail.vue, views/Scanning.vue, views/v2/DashboardV2.vue | ✓ 保留 |
| 137 | `POST /projects/{project_id}/scans/{scan_id}/stop` | views/Scanning.vue | ✓ 保留 |
| 138 | `POST /projects/{project_id}/scope` | components/ScopeManager.vue | ✓ 保留 |
| 139 | `POST /projects/{project_id}/score-risks` | views/ProjectDetail.vue | ✓ 保留 |
| 140 | `POST /projects/{project_id}/screenshots` | views/Findings.vue, views/ProjectDetail.vue | ✓ 保留 |
| 141 | `POST /projects/{project_id}/sessions/start` | views/ProjectDetail.vue | ✓ 保留 |
| 142 | `POST /projects/{project_id}/sessions/{session_id}/activity` | stores/api.js | ✓ 保留 |
| 143 | `POST /projects/{project_id}/sessions/{session_id}/end` | views/ProjectDetail.vue | ✓ 保留 |
| 144 | `POST /report-templates` | views/ReportTemplates.vue | ✓ 保留 |
| 145 | `POST /report-templates/upload-logo` | views/ReportTemplates.vue | ✓ 保留 |
| 146 | `POST /report-templates/{template_id}/duplicate` | views/ReportTemplates.vue | ✓ 保留 |
| 147 | `POST /templates/apply/{template_id}` | views/Projects.vue | ✓ 保留 |
| 148 | `POST /templates/from-project/{project_id}` | views/ProjectDetail.vue | ✓ 保留 |
| 149 | `POST /testing/assignments` | views/ManualTesting.vue | ✓ 保留 |
| 150 | `POST /testing/checklists/init-builtin` | views/ManualTesting.vue | ✓ 保留 |
| 151 | `POST /testing/checklists/{checklist_id}/results` | views/ManualTesting.vue | ✓ 保留 |
| 152 | `POST /testing/notes` | views/ManualTesting.vue | ✓ 保留 |
| 153 | `POST /testing/payloads` | views/ManualTesting.vue | ✓ 保留 |
| 154 | `POST /tools/ai-scan` | views/AIScan.vue | ✓ 保留 |
| 155 | `POST /tools/alert/triage` | views/AlertTriage.vue | ✓ 保留 |
| 156 | `POST /tools/api-diff` | views/ApiDiff.vue | ✓ 保留 |
| 157 | `POST /tools/cicd/audit` | views/CicdAudit.vue | ✓ 保留 |
| 158 | `POST /tools/log/analyze` | views/LogAnalysis.vue | ✓ 保留 |
| 159 | `POST /tools/mobile-scan` | views/MobileScan.vue | ✓ 保留 |
| 160 | `POST /tools/tls-probe` | views/Baseline.vue | ✓ 保留 |
| 161 | `PUT /auth/me` | views/Profile.vue | ✓ 保留 |
| 162 | `PUT /auth/settings/system` | views/Settings.vue | ✓ 保留 |
| 163 | `PUT /auth/users/{user_id}` | views/Settings.vue | ✓ 保留 |
| 164 | `PUT /plugins/{plugin_id}/toggle` | views/Plugins.vue | ✓ 保留 |
| 165 | `PUT /projects/{project_id}` | views/Projects.vue | ✓ 保留 |
| 166 | `PUT /projects/{project_id}/assets/{asset_id}` | views/Assets.vue | ✓ 保留 |
| 167 | `PUT /projects/{project_id}/findings/{finding_id}` | views/Findings.vue | ✓ 保留 |
| 168 | `PUT /projects/{project_id}/ops/cleanup/{item_id}/mark` | views/Operations.vue | ✓ 保留 |
| 169 | `PUT /report-templates/{template_id}` | views/ReportTemplates.vue | ✓ 保留 |
| 170 | `PUT /testing/assignments/{assignment_id}/complete` | views/ManualTesting.vue | ✓ 保留 |
| 171 | `GET /api/health` | 后端别名，前端统一用 /health（同一个健康检查） | 未使用 |
| 172 | `GET /api/search` | 后端别名，前端统一用 /search | 未使用 |
| 173 | `GET /metrics` | Prometheus 抓取端点，给监控系统用，浏览器不需要 | 未使用 |
| 174 | `GET /playbooks` | Playbook 聚合视图；项目详情已直接列 recordings（含 is_playbook 标记），无独立页面需求 | 未使用 |
| 175 | `GET /projects/{project_id}/proxy-route` | 可选高级功能（目标该走哪个代理），当前无页面承载 | 未使用 |
| 176 | `GET /projects/{project_id}/screenshots/{screenshot_id}/view` | ProjectDetail.vue / Findings.vue（后端返回的 view_url 字段即此端点，直接作 img src） | ✓ 保留（脚本抓不到） |
| 177 | `POST /auth/register` | 单管理员部署，没有自助注册入口；建用户走设置页 POST /auth/users | 未使用 |
| 178 | `POST /templates` | 空模板创建；实际模板都由「项目存为模板」(POST /templates/from-project) 产生 | 未使用 |

