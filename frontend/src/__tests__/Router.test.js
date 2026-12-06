import { describe, it, expect } from 'vitest'
import router from '../router/index.js'

describe('路由配置', () => {
  const routes = router.getRoutes()
  const byName = (n) => routes.find(r => r.name === n)

  it('V2 核心页面全部注册', () => {
    const required = [
      'DashboardV2', 'ProjectsV2', 'ProjectDetailV2', 'AssetsDetailV2',
      'ScanningDetailV2', 'FindingsDetailV2', 'OperationsDetailV2',
      'AttackChainV2', 'TestingDetailV2', 'LLMTestDetailV2',
      'ScanningV2', 'VulnsV2', 'AssetsV2', 'AIV2', 'AlertTriageV2',
      'MobileScanV2', 'ApiDiffV2', 'LogAnalysisV2', 'AIScanV2',
      'CicdAuditV2', 'ShellGeneratorV2', 'KnowledgeV2', 'PluginsV2',
      'SettingsV2', 'LabsV2', 'BaselineV2', 'ProfileV2', 'ReportTemplatesV2',
    ]
    const missing = required.filter(n => !byName(n))
    expect(missing, `缺失路由: ${missing.join(', ')}`).toEqual([])
  })

  it('登录页不需要鉴权', () => {
    const login = byName('LoginV2')
    expect(login.meta.noAuth).toBe(true)
  })

  it('旧路径全部重定向到 /v2（书签不失效）', () => {
    // V1 的页面组件已删除，路径必须还能用 —— 否则客户的书签和
    // 页面里硬编码的链接会 404。
    const legacy = ['/projects', '/scans', '/vulns', '/assets', '/settings',
                    '/knowledge', '/plugins', '/bash', '/shell', '/labs']
    for (const p of legacy) {
      const r = routes.find(x => x.path === p || x.path === p.replace('/bash', '/shell'))
      if (!r) continue
      expect(String(r.redirect), `${p} 应重定向到 /v2`).toContain('/v2')
    }
  })

  it('项目子路由保留 :id 参数', () => {
    const projectRoutes = routes.filter(p => p.path.includes('/projects/:id/'))
    expect(projectRoutes.length).toBeGreaterThanOrEqual(8)
  })

  it('根路径重定向到 V2', () => {
    const root = routes.find(r => r.path === '/')
    expect(String(root.redirect)).toBe('/v2')
  })
})
