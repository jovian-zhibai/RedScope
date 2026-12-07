import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'

import Dashboard from '../views/v2/DashboardV2.vue'

const get = vi.fn()
vi.mock('../stores/api', () => ({ default: { get: (...a) => get(...a), post: vi.fn() } }))

const Blank = { template: '<div />' }

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/v2', component: Blank },
      { path: '/v2/vulns', component: Blank },
      { path: '/v2/scanning', component: Blank },
      { path: '/v2/projects', component: Blank },
      { path: '/v2/projects/:id', component: Blank },
      { path: '/v2/projects/:id/findings', component: Blank },
      { path: '/v2/projects/:id/scanning', component: Blank },
    ],
  })
}

const day = (n) => {
  const d = new Date()
  d.setDate(d.getDate() - n)
  return d.toISOString()
}

const fixture = () => ({
  summary: {
    active_projects: 3,
    total_findings: 9,
    critical_high: 4,
    fix_rate: 33,
    active_scans: [{ id: 1, task_name: '内网全量', progress: 40, project_id: 9 }],
    recent_projects: [{ id: 9, name: '某银行内网评估', mode: 'combat', client_name: '某银行' }],
    recent_findings: [
      { id: 11, title: 'SQL 注入', severity: 'critical', project_id: 9, host: '10.0.0.8', created_at: day(1) },
    ],
  },
  findings: {
    items: [
      { id: 11, title: 'SQL 注入', severity: 'critical', fix_status: 'unfixed', project_id: 9, created_at: day(1) },
      { id: 12, title: '弱口令', severity: 'high', fix_status: 'retest_pending', project_id: 9, created_at: day(2) },
      { id: 13, title: '信息泄露', severity: 'medium', fix_status: 'fixed', project_id: 8, created_at: day(3) },
    ],
    stats: { total: 9, critical: 2, high: 2 },
  },
  scans: {
    items: [
      { id: 1, task_name: '内网全量', status: 'completed', project_id: 9, vulns_found: 5, created_at: day(1) },
      {
        id: 2, task_name: '外网初筛', status: 'failed', project_id: 9, vulns_found: 0, created_at: day(2),
        fail_reason: 'nuclei: dial tcp 10.0.0.9:443: connect: connection refused',
      },
      { id: 3, task_name: '边界复扫', status: 'completed', project_id: 8, vulns_found: 1, created_at: day(3) },
    ],
  },
  projects: { items: [{ id: 9, name: '某银行内网评估', mode: 'combat', client_name: '某银行', auth_end_date: '2026-12-20', asset_count: 12, finding_count: 6 }] },
  health: { database: 'ok', redis: 'ok' },
})

function mockApi(data = fixture()) {
  get.mockImplementation((url) => {
    if (url === '/dashboard/summary') return Promise.resolve(data.summary)
    if (url === '/global/findings') return Promise.resolve(data.findings)
    if (url === '/global/scans') return Promise.resolve(data.scans)
    if (url === '/projects') return Promise.resolve(data.projects)
    if (url === '/health') return Promise.resolve(data.health)
    return Promise.resolve({})
  })
}

const mountPage = () => mount(Dashboard, { global: { plugins: [makeRouter(), ElementPlus] } })

const text = (wrapper) => wrapper.text().replace(/\s+/g, ' ')

describe('DashboardV2.vue（态势总览）', () => {
  beforeEach(() => get.mockReset())

  it('聚焦条说清项目数与漏洞总数，英雄数字取 summary 的严重/高危', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const body = text(wrapper)
    expect(body).toContain('3 个项目')
    expect(body).toContain('9 条漏洞')
    expect(wrapper.find('.dash-hero__value').text()).toContain('4')
    expect(body).toContain('严重 / 高危')
  })

  it('扫描健康度按完成/失败算完成率，并列出最近一次失败', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    // 3 轮里 2 轮完成 → 67%
    expect(wrapper.find('.dash-scan__value').text()).toContain('67')
    const body = text(wrapper)
    expect(body).toContain('2 完成')
    expect(body).toContain('1 失败/中止')
    expect(body).toContain('最近一次失败：外网初筛')
    expect(wrapper.findAll('.dash-scan__cell')).toHaveLength(3)
  })

  it('样本不足时明说口径，不假装是全量', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()
    // stats.total=9，样本 3 条
    expect(text(wrapper)).toContain('按最近 3 条统计（共 9 条）')
  })

  it('异常项按「能动手」的顺序出现，且可点', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const chips = wrapper.findAll('.dash-chip').map((c) => c.text().replace(/\s+/g, ' '))
    expect(chips.some((c) => c.includes('严重/高危未修复'))).toBe(true)
    expect(chips.some((c) => c.includes('等待复测'))).toBe(true)
    expect(chips.some((c) => c.includes('扫描失败'))).toBe(true)
  })

  it('活动流把进行中的扫描和最新漏洞放在一条时间线上', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const feed = wrapper.findAll('.dash-feed__item').map((i) => i.text().replace(/\s+/g, ' '))
    expect(feed.some((t) => t.includes('扫描中') && t.includes('内网全量'))).toBe(true)
    expect(feed.some((t) => t.includes('SQL 注入') && t.includes('10.0.0.8'))).toBe(true)
  })

  it('失败扫描把引擎给的原始原因显示出来（最多两行）', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.text()).toContain('connection refused')
    expect(wrapper.find('.dash-scan__fail-why').attributes('title')).toContain('nuclei')
  })

  it('英雄号下面能直接进复测队列', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const action = wrapper.find('.dash-hero__action')
    expect(action.exists()).toBe(true)
    // 样本里有 1 条 retest_pending
    expect(action.text()).toContain('去复测队列（1）')
    await action.trigger('click')
    await flushPromises()
  })

  it('时间范围切到 30 天后标题与口径一起变', async () => {
    mockApi()
    const wrapper = mountPage()
    await flushPromises()

    const btns = wrapper.findAll('.dash-range__btn')
    expect(btns.map((b) => b.text())).toEqual(['7 天', '14 天', '30 天'])
    await btns[2].trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('近 30 天新增漏洞')
    expect(btns[2].classes()).toContain('is-on')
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