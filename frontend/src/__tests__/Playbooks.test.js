import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'

import Playbooks from '../views/Playbooks.vue'

const get = vi.fn()

vi.mock('../stores/api', () => ({
  default: { get: (...args) => get(...args) },
}))

const Blank = { template: '<div />' }

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/v2/projects', component: Blank },
      { path: '/v2/projects/:id', component: Blank },
    ],
  })
}

const mountPage = () => mount(Playbooks, {
  global: { plugins: [makeRouter(), ElementPlus] },
})

describe('Playbooks.vue（战术库）', () => {
  beforeEach(() => get.mockReset())

  it('把接口返回的 Playbook 列成表，项目名显示成人看得懂的名字', async () => {
    get.mockImplementation((url) => {
      if (url === '/playbooks') {
        return Promise.resolve({
          items: [
            { id: 1, title: 'Windows 域内信息收集', commands_count: 12, project_id: 9, recorded_at: '2026-12-01T10:00:00' },
            { id: 2, title: 'Tomcat 弱口令到 Godzilla', commands_count: 7, project_id: 9, recorded_at: '2026-12-02T11:00:00' },
          ],
        })
      }
      return Promise.resolve({ items: [{ id: 9, name: '某银行内网评估' }] })
    })

    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.text()).toContain('Windows 域内信息收集')
    expect(wrapper.text()).toContain('Tomcat 弱口令到 Godzilla')
    expect(wrapper.text()).toContain('某银行内网评估')
    expect(wrapper.text()).toContain('12')
    // 统计条：战术总数 / 覆盖项目 / 累计命令
    expect(wrapper.text()).toContain('战术总数')
    expect(wrapper.text()).toContain('19')
  })

  it('接口失败时显示后端原因，而不是伪装成「没有数据」', async () => {
    get.mockImplementation((url) => {
      if (url === '/playbooks') {
        return Promise.reject({ response: { data: { detail: '数据库连接失败' } } })
      }
      return Promise.resolve({ items: [] })
    })

    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.text()).toContain('数据库连接失败')
    expect(wrapper.text()).not.toContain('战术库还是空的')
  })

  it('空列表给出「怎么产生第一条」的引导', async () => {
    get.mockImplementation(() => Promise.resolve({ items: [] }))
    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.text()).toContain('战术库还是空的')
    expect(wrapper.text()).toContain('保存为 Playbook')
  })
})