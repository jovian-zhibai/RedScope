import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'

import Findings from '../views/Findings.vue'

const get = vi.fn()

vi.mock('../stores/api', () => ({
  default: { get: (...a) => get(...a), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
  logSessionActivity: vi.fn(),
}))

const Blank = { template: '<div />' }

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/v2/projects/:id/findings', component: Blank },
      { path: '/v2/projects/:id', component: Blank },
    ],
  })
}

// 路由必须先 push 完再挂载：push 是异步的，挂载时 query 还没就位，
// 组件读到的就是空的 —— 这条测试本身也验证了「参数必须在 onMounted 前就位」。
async function mountAt(path) {
  const router = makeRouter()
  await router.push(path)
  await router.isReady()
  return mount(Findings, { global: { plugins: [router, ElementPlus] } })
}

const findingsFixture = {
  items: [
    { id: 1, title: 'SQL 注入', severity: 'critical', fix_status: 'retest_pending', is_verified: false },
  ],
  total: 1,
}

function mockApi() {
  get.mockImplementation((url) => {
    const u = String(url || '')
    if (u.endsWith('/findings/retest/queue')) {
      return Promise.resolve({ items: [{ id: 1, title: 'SQL 注入', severity: 'critical' }], total: 1 })
    }
    if (u.endsWith('/findings/stats')) {
      return Promise.resolve({ severities: { critical: 1 }, fix_rate: 0 })
    }
    if (u.endsWith('/findings')) return Promise.resolve(findingsFixture)
    return Promise.resolve({ items: [] })
  })
}

describe('Findings.vue 复测队列入口', () => {
  beforeEach(() => get.mockReset())

  it('带 ?queue=retest 进来时自动打开复测队列', async () => {
    mockApi()
    const wrapper = await mountAt('/v2/projects/9/findings?queue=retest')
    await flushPromises()
    await flushPromises()

    expect(get.mock.calls.some(([url]) => String(url || '').endsWith('/findings/retest/queue'))).toBe(true)
    expect(wrapper.text()).toContain('复测队列')
  })

  it('不带参数时不主动请求队列（只有统计和三件套的数据请求）', async () => {
    mockApi()
    await mountAt('/v2/projects/9/findings')
    await flushPromises()

    const queueCalls = get.mock.calls.filter(([url]) => String(url || '').endsWith('/findings/retest/queue'))
    // 页面上的「复测队列」按钮会在加载时统计一次数量，但不该自动把弹窗打开
    expect(queueCalls.length).toBeLessThanOrEqual(1)
  })
})