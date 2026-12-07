import { createRouter, createWebHistory } from 'vue-router'

const routes = [
  { path: '/', redirect: '/v2' },

  // 工作台
  { path: '/projects', redirect: '/v2/projects' },
  { path: '/projects/:id', redirect: '/v2/projects/:id' },
  { path: '/projects/:id/assets', redirect: '/v2/projects/:id/assets' },
  { path: '/projects/:id/scanning', redirect: '/v2/projects/:id/scanning' },
  { path: '/projects/:id/findings', redirect: '/v2/projects/:id/findings' },
  { path: '/projects/:id/operations', redirect: '/v2/projects/:id/operations' },
  { path: '/projects/:id/attack-chain', redirect: '/v2/projects/:id/attack-chain' },
  { path: '/projects/:id/testing', redirect: '/v2/projects/:id/testing' },
  { path: '/projects/:id/llm-test', redirect: '/v2/projects/:id/llm-test' },

  // 全局视图
  { path: '/assets', redirect: '/v2/assets' },
  { path: '/scans', redirect: '/v2/scanning' },
  { path: '/vulns', redirect: '/v2/vulns' },
  // 旧路由兼容
  { path: '/warroom', redirect: '/v2/projects' },
  { path: '/redblue', redirect: '/v2/projects' },
  { path: '/testing', redirect: '/v2/projects' },

  { path: '/shell', redirect: '/v2/shell' },
  { path: '/alert-triage', redirect: '/v2/alert-triage' },
  { path: '/mobile-scan', redirect: '/v2/mobile-scan' },
  { path: '/api-diff', redirect: '/v2/api-diff' },
  { path: '/log-analysis', redirect: '/v2/log-analysis' },
  { path: '/ai-scan', redirect: '/v2/ai-scan' },
  { path: '/cicd', redirect: '/v2/cicd' },

  // 智能
  { path: '/ai', redirect: '/v2/ai' },
  { path: '/knowledge', redirect: '/v2/knowledge' },

  // 系统
  { path: '/plugins', redirect: '/v2/plugins' },
  { path: '/baseline', redirect: '/v2/baseline' },
  { path: '/labs', redirect: '/v2/labs' },
  { path: '/report-templates', redirect: '/v2/report-templates' },
  { path: '/users', redirect: '/v2/settings' },
  { path: '/tenants', redirect: '/v2/settings' },
  { path: '/settings', redirect: '/v2/settings' },
  { path: '/profile', redirect: '/v2/profile' },
  { path: '/notifications', redirect: '/profile' },

  // 独立页面
  { path: '/login', redirect: '/v2/login' },

  // ═══ V2 新版界面 ═══
  {
    path: '/v2',
    component: () => import('../layouts/LayoutV2.vue'),
    children: [
      { path: '', name: 'DashboardV2', component: () => import('../views/v2/DashboardV2.vue'), meta: { title: 'SITUATION OVERVIEW' } },
      { path: 'projects', name: 'ProjectsV2', component: () => import('../views/Projects.vue'), meta: { title: 'PROJECTS' } },
      { path: 'playbooks', name: 'PlaybooksV2', component: () => import('../views/Playbooks.vue'), meta: { title: 'PLAYBOOKS' } },
      { path: 'projects/:id', name: 'ProjectDetailV2', component: () => import('../views/ProjectDetail.vue'), meta: { title: 'PROJECT DETAIL' } },
      { path: 'projects/:id/assets', name: 'AssetsDetailV2', component: () => import('../views/Assets.vue'), meta: { title: 'ASSETS' } },
      { path: 'projects/:id/scanning', name: 'ScanningDetailV2', component: () => import('../views/Scanning.vue'), meta: { title: 'SCAN OPERATIONS' } },
      { path: 'projects/:id/findings', name: 'FindingsDetailV2', component: () => import('../views/Findings.vue'), meta: { title: 'VULNERABILITIES' } },
      { path: 'projects/:id/operations', name: 'OperationsDetailV2', component: () => import('../views/Operations.vue'), meta: { title: 'OPERATIONS' } },
      { path: 'projects/:id/attack-chain', name: 'AttackChainV2', component: () => import('../views/AttackChain.vue'), meta: { title: 'ATTACK CHAIN' } },
      { path: 'projects/:id/testing', name: 'TestingDetailV2', component: () => import('../views/ManualTesting.vue'), meta: { title: 'MANUAL TESTING' } },
      { path: 'projects/:id/llm-test', name: 'LLMTestDetailV2', component: () => import('../views/LLMTest.vue'), meta: { title: 'LLM SECURITY' } },
      { path: 'scanning', name: 'ScanningV2', component: () => import('../views/ScansGlobal.vue'), meta: { title: 'SCAN OPERATIONS' } },
      // 别名：/v2/scans 和 /v2/scanning 都能进（人习惯说 scans）
      { path: 'scans', redirect: '/v2/scanning' },
      { path: 'vulns', name: 'VulnsV2', component: () => import('../views/VulnsGlobal.vue'), meta: { title: 'VULNERABILITIES' } },
      { path: 'assets', name: 'AssetsV2', component: () => import('../views/AssetsGlobal.vue'), meta: { title: 'ASSETS' } },
      { path: 'ai', name: 'AIV2', component: () => import('../views/AIAssistant.vue'), meta: { title: 'AI ASSISTANT' } },
      { path: 'alert-triage', name: 'AlertTriageV2', component: () => import('../views/AlertTriage.vue'), meta: { title: 'ALERT TRIAGE' } },
      { path: 'mobile-scan', name: 'MobileScanV2', component: () => import('../views/MobileScan.vue'), meta: { title: 'MOBILE' } },
      { path: 'api-diff', name: 'ApiDiffV2', component: () => import('../views/ApiDiff.vue'), meta: { title: 'API DIFF' } },
      { path: 'log-analysis', name: 'LogAnalysisV2', component: () => import('../views/LogAnalysis.vue'), meta: { title: 'LOG ANALYSIS' } },
      { path: 'ai-scan', name: 'AIScanV2', component: () => import('../views/AIScan.vue'), meta: { title: 'AI EXPOSURE' } },
      { path: 'cicd', name: 'CicdAuditV2', component: () => import('../views/CicdAudit.vue'), meta: { title: 'SUPPLY CHAIN' } },
      { path: 'shell', name: 'ShellGeneratorV2', component: () => import('../views/ShellGenerator.vue'), meta: { title: 'SHELL GEN' } },
      { path: 'knowledge', name: 'KnowledgeV2', component: () => import('../views/Knowledge.vue'), meta: { title: 'INTEL' } },
      { path: 'plugins', name: 'PluginsV2', component: () => import('../views/Plugins.vue'), meta: { title: 'ENGINES' } },
      { path: 'settings', name: 'SettingsV2', component: () => import('../views/Settings.vue'), meta: { title: 'SETTINGS' } },
      { path: 'labs', name: 'LabsV2', component: () => import('../views/Labs.vue'), meta: { title: 'LABS' } },
      { path: 'baseline', name: 'BaselineV2', component: () => import('../views/Baseline.vue'), meta: { title: 'BASELINE' } },
      { path: 'profile', name: 'ProfileV2', component: () => import('../views/Profile.vue'), meta: { title: 'PROFILE' } },
      { path: 'report-templates', name: 'ReportTemplatesV2', component: () => import('../views/ReportTemplates.vue'), meta: { title: 'REPORT TEMPLATES' } },
    ]
  },
  // 404 兜底：没有任何匹配就显示提示页，而不是整页白屏。
  // 白屏是用户最怕的形态 —— 既不知道是地址错了还是系统挂了。
  {
    path: '/:pathMatch(.*)*',
    name: 'NotFound',
    component: () => import('../views/v2/NotFound.vue'),
    meta: { title: '页面不存在', noAuth: true },
  },

  { path: '/v2/dashboard', redirect: '/v2' },
  { path: '/v2/login', name: 'LoginV2', component: () => import('../views/v2/LoginV2.vue'), meta: { title: '登录', noAuth: true, noLayout: true } },
]

const router = createRouter({ history: createWebHistory(), routes })

router.beforeEach((to, from, next) => {
  // V1 界面已删除，登录页固定是 V2 版本。
  // 原来这里按 localStorage 的 rs_ui_version 二选一，
  // 删掉 V1 后 'Login' 这个名字不存在了，next({name:'Login'}) 会
  // 导航失败 → router-view 渲染空 → 整页白屏。
  const LOGIN_ROUTE = 'LoginV2'

  if (to.meta.noAuth) {
    next(); return
  }

  const token = localStorage.getItem('token')

  if (!token) { next({ name: LOGIN_ROUTE, query: { redirect: to.fullPath } }); return }
  try {
    const payload = JSON.parse(atob(token.split('.')[1]))
    if (payload.exp && payload.exp * 1000 < Date.now()) {
      localStorage.removeItem('token')
      // 带上去处：过期重登后应该回到原来那一页，而不是掉到首页
      next({ name: LOGIN_ROUTE, query: { redirect: to.fullPath } })
      return
    }
  } catch {
    localStorage.removeItem('token')
    next({ name: LOGIN_ROUTE, query: { redirect: to.fullPath } })
    return
  }

  next()
})

export default router
