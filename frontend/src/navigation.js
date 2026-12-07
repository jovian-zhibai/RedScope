// 导航与命令面板的唯一数据源。
//
// 之前侧栏的 19 项写死在 LayoutV2 里，命令面板要另抄一份 —— 两处一定会走偏：
// 事实上就出过「报告模板」写的是 /report-templates 而不是 /v2/report-templates，
// 激活态永远不亮。所以这里只留一份，侧栏和 ⌘K 都从它派生。

export const NAV_GROUPS = [
  {
    title: '作战',
    items: [
      { to: '/v2', label: '态势总览', icon: 'DataBoard', desc: '今天该先处理什么' },
      { to: '/v2/scanning', label: '扫描任务', icon: 'VideoPlay', desc: '跨项目扫描进度与失败' },
      { to: '/v2/vulns', label: '漏洞管理', icon: 'Warning', desc: '全部漏洞，按等级筛' },
      { to: '/v2/assets', label: '资产管理', icon: 'Monitor', desc: '跨项目资产与存活' },
    ],
  },
  {
    title: '工具',
    items: [
      { to: '/v2/mobile-scan', label: '移动应用', icon: 'Iphone', desc: 'APK / wxapkg 静态分析' },
      { to: '/v2/api-diff', label: 'API 越权', icon: 'Connection', desc: 'BOLA / BFLA 换身份对比' },
      { to: '/v2/alert-triage', label: '告警分析', icon: 'Bell', desc: 'WAF / EDR 告警分诊' },
      { to: '/v2/log-analysis', label: '日志分析', icon: 'Document', desc: 'access.log 攻击痕迹' },
      { to: '/v2/ai-scan', label: 'AI 暴露面', icon: 'Cpu', desc: 'Ollama / Langflow 裸奔服务' },
      { to: '/v2/cicd', label: '供应链检测', icon: 'Share', desc: 'GitHub Actions 高发入口' },
      { to: '/v2/shell', label: '反弹 Shell', icon: 'Promotion', desc: '18 种模板与监听命令' },
      { to: '/v2/baseline', label: '合规检测', icon: 'Grid', desc: '等保基线 + TLS / 国密' },
    ],
  },
  {
    title: '管理',
    items: [
      { to: '/v2/projects', label: '项目管理', icon: 'FolderOpened', desc: '项目、授权期、模板' },
      { to: '/v2/playbooks', label: '战术库', icon: 'Notebook', desc: '跨项目复用的打法记录' },
      { to: '/v2/ai', label: 'AI 助手', icon: 'MagicStick', desc: '自然语言查询与建议' },
      { to: '/v2/knowledge', label: '漏洞情报', icon: 'Reading', desc: 'CVE 库与手动录入' },
      { to: '/v2/plugins', label: '工具引擎', icon: 'SetUp', desc: '引擎开关与可用性' },
      { to: '/v2/labs', label: '靶场自检', icon: 'Aim', desc: '起靶场验证引擎真的能打' },
      { to: '/v2/report-templates', label: '报告模板', icon: 'Files', desc: '章节、封面、署名' },
      // 「系统」原来是单独一组，但组里只有它一个 —— 一级分组头只服务一个条目，
      // 多一层却没有多一个信息。等真有第二个系统级页面（账号、许可证）再拆出去。
      { to: '/v2/settings', label: '系统设置', icon: 'Setting', desc: '用户、通知、LLM 配置' },
    ],
  },
]

/** 侧栏沿用、命令面板也用的平铺列表 */
export const ALL_PAGES = NAV_GROUPS.flatMap((g) =>
  g.items.map((item) => ({ ...item, group: g.title })),
)

/** 项目内的二级页面：有项目上下文时才出现在命令面板里 */
export const PROJECT_PAGES = [
  { path: '', label: '项目概览', desc: '概览卡与最近动静' },
  { path: '/assets', label: '项目资产', desc: '本项目的资产清单' },
  { path: '/scanning', label: '项目扫描', desc: '起扫描、看进度' },
  { path: '/findings', label: '项目漏洞', desc: '复测、误报、修复状态' },
  { path: '/operations', label: '作战记录', desc: '主机、凭据、代理、战利品' },
  { path: '/attack-chain', label: '攻击链', desc: '入口到横向的推导' },
  { path: '/testing', label: '手工测试', desc: '按清单逐项确认' },
  { path: '/llm-test', label: 'LLM 测试', desc: '大模型安全用例' },
]

/** 侧栏高亮规则：项目详情及其子页都算「项目管理」 */
export function isNavActive(path, target) {
  if (target === '/v2') return path === '/v2' || path === '/v2/'
  return path.startsWith(target)
}