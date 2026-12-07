import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'

import Dashboard from '../views/v2/DashboardV2.vue'

const get = vi.fn()
vi.mock('../stores/api', () => ({ default: { get: (...a) => get(...a), post: vi.fn() } }))

const Blank = { template: '<div />' }

const today = new Date()
const iso = (offsetDays) => {
  const d = new Date(today)
  d.setDate(d.getDate() + offsetDays)
  return d.toISOString().slice(0, 10)
}

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/v2', component: Blank },
      { path: '/v2/projects', component: Blank },
      { path: '/v2/projects/:id', component: Blank },
      { path: '/v2/vulns', component: Blank },
      { path: '/v2/scanning', component: Blank },
    ],
  })
}

function fixture() {
  return {
    summary: {
      active_projects: 3,
      projects_without_scope: 1,
      boundary_violations_30d: 2,
      plugin_count: 16,
      active_scans: [],
      recent_projects: [
        {
          id: 9, name: '某银行内网评估', client_name: '某城商行', mode: 'combat',
          asset_count: 10, finding_count: 22, retest_pending: 4, has_report: true,
          auth_end_date: iso(5), last_activity: new Date().toISOString(), status: 'active',
        },
        {
          id: 8, name: '某制造企业外网', client_name: '某制造', mode: 'combat',
          asset_count: 8, finding_count: 11, retest_pending: 0, has_report: false,
          auth_end_date: iso(-2), last_activity: new Date(Date.now() - 86400000).toISOString(), status: 'active',
        },
        {
          id: 7, name: '空白项目', client_name: '', mode: 'range',
          asset_count: 0, finding_count: 0, retest_pending: 0, has_report: false,
          auth_end_date: iso(60), last_activity: new Date(Date.now() - 2 * 86400000).toISOString(), status: 'active',
        },
      ],
    },
    projects: {
      items: [
        { id: 9, name: '某银行内网评估', mode: 'combat', auth_end_date: iso(5) },
        { id: 8, name: '某制造企业外网', mode: 'combat', auth_end_date: iso(-2) },
        { id: 7, name: '空白项目', mode: 'range', auth_end_date: iso(60) },
      ],
    },
    findings: { stats: { total: 40, by_status: { unfixed: 27, retest_pending: 3, reopen: 1, fixed: 5 }, unverified: 12 } },
    reports: { items: [], projects_without_report: 2, total: 1 },
    scans: {
      items: [
        { id: 1, task_name: '内网全量', status: 'completed', project_id: 9, fail_reason: null },
        { id: 2, task_name: '外网初筛', status: 'failed', project_id: 9, fail_reason: 'nuclei: connection refused' },
        { id: 3, task_name: '边界复扫', status: 'running', project_id: 8, progress: 40 },
      ],
    },
    plugins: { items: [{ is_enabled: true }, { is_enabled: true }, { is_enabled: false }] },
    health: { database: 'ok', redis: 'ok' },
    trend: { labels: ['11/30', '12/01'], new: [2, 3], retested: [0, 1] },
  }
}

function mockApi(data = fixture()) {
  get.mockImplementation((url) => {
    if (url === '/dashboard/summary') return Promise.resolve(data.summary)
    if (url === '/projects') return Promise.resolve(data.projects)
    if (url === '/global/findings') return Promise.resolve(data.findings)
    if (url === '/global/reports') return Promise.resolve(data.reports)
    if (url === '/global/scans') return Promise.resolve(data.scans)
    if (url === '/plugins') return Promise.resolve(data.plugins)
    if (url === '/health') return Promise.resolve(data.health)
    if (url === '/dashboard/trend') return Promise.resolve(data.trend)
    return Promise.resolve({})
  })
}

const mountPage = () => mount(Dashboard, { global: { plugins: [makeRouter(), ElementPlus] } })
const text = (w) => w.text().replace(/\s+/g, ' ')

describe('DashboardV2.vue（态势总览）', () => {
  beforeEach(() => get.mockReset())

  it('合规红线：过期授权、未配范围、越界拦截都要出现', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const alerts = wrapper.findAll('.dash-alert').map((a) => a.text().replace(/\s+/g, ' '))
    expect(alerts.some((a) => a.includes('授权已过期'))).toBe(true)
    expect(alerts.some((a) => a.includes('7 天内到期'))).toBe(true)
    expect(alerts.some((a) => a.includes('实战项目未配授权范围'))).toBe(true)
    expect(alerts.some((a) => a.includes('近 30 天越界拦截'))).toBe(true)
  })

  it('今日待办：待复测含复发，未验证与待出报告取后端统计', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const todos = wrapper.findAll('.dash-todo')
    const byLabel = Object.fromEntries(
      todos.map((t) => [t.find('.dash-todo__label').text(), t.find('.dash-todo__value').text()]),
    )
    expect(byLabel['待复测']).toBe('4') // retest_pending 3 + reopen 1
    expect(byLabel['未验证线索']).toBe('12')
    expect(byLabel['待出报告']).toBe('2')
    expect(byLabel['扫描失败']).toBe('1')
  })

  it('项目看板：按最近活动排序，阶段按「扫描中 → 已出报告 → 复测中 → 验证中 → 未开工」判定', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const rows = wrapper.findAll('.dash-board__row:not(.dash-board__row--head)')
    expect(rows).toHaveLength(3)

    const staged = rows.map((r) => ({
      name: r.find('.rs-cell-title').text(),
      stage: r.find('.dash-stage').text(),
      auth: r.find('.rs-status').text(),
    }))
    // 最近活动最新的排第一
    expect(staged[0].name).toBe('某银行内网评估')
    expect(staged[0].auth).toContain('剩')
    // 项目 8 正在跑扫描 → 扫描中；项目 9 出过报告 → 已出报告
    expect(staged.find((s) => s.name === '某制造企业外网').stage).toBe('扫描中')
    expect(staged.find((s) => s.name === '某银行内网评估').stage).toBe('已出报告')
    expect(staged.find((s) => s.name === '空白项目').stage).toBe('未开工')
  })

  it('趋势：默认 14 天，切到 30 天会重新请求', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const trendCalls = () => get.mock.calls.filter(([url]) => url === '/dashboard/trend').map(([, cfg]) => cfg?.params?.days)
    expect(trendCalls()).toContain(14)
    await wrapper.findAll('.dash-range__btn')[2].trigger('click')
    await flushPromises()
    expect(trendCalls()).toContain(30)
  })

  it('作战能力：引擎启用数、队列、最近失败原因', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const body = text(wrapper)
    expect(body).toContain('2 / 3 启用')
    expect(body).toContain('1 个运行中')
    expect(body).toContain('connection refused')
  })

  it('接口失败显示后端原因，不留白', async () => {
    get.mockImplementation((url) => {
      if (url === '/dashboard/summary') return Promise.reject({ response: { data: { detail: '数据库连接失败' } } })
      return Promise.resolve({ items: [], stats: {} })
    })
    const wrapper = mountPage()
    await flushPromises()

    expect(text(wrapper)).toContain('数据没取到')
    expect(text(wrapper)).toContain('数据库连接失败')
  })
})