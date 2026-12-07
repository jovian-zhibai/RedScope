import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'

import CommandPalette from '../components/CommandPalette.vue'

// 命令面板会打 /search。测试里不碰网络，只验「搜索回来了能不能渲染」。
vi.mock('../stores/api', () => ({
  default: {
    get: vi.fn(() => Promise.resolve({
      projects: [{ id: 7, name: '某银行内网评估' }],
      findings: [{ id: 9, project_id: 7, title: 'SQL 注入', severity: 'critical' }],
      assets: [{ id: 3, project_id: 7, host: '10.0.0.8', port: 8080 }],
      knowledge: [],
    })),
  },
}))

const Blank = { template: '<div />' }

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: Blank },
      { path: '/v2', component: Blank },
      { path: '/v2/projects', component: Blank },
      { path: '/v2/projects/:id', component: Blank },
      { path: '/v2/projects/:id/findings', component: Blank },
      { path: '/v2/projects/:id/assets', component: Blank },
      { path: '/v2/playbooks', component: Blank },
    ],
  })
}

// 用一层父组件接 v-model：关闭面板要把 v-if 真的关掉，
// 只断言组件 emit 了 false 是测不到「用户还看得见面板」这种问题的。
function mountPalette(props = {}) {
  const router = makeRouter()
  const Harness = {
    components: { CommandPalette },
    data: () => ({ open: true, extra: props }),
    template: '<CommandPalette v-model="open" :actions="extra.actions || []" />',
  }
  const wrapper = mount(Harness, {
    global: { plugins: [router, ElementPlus] },
    attachTo: document.body,
  })
  return { wrapper, router }
}

const panelOpen = () => !!document.querySelector('.rs-cmd__panel')

const bodyText = () => document.body.textContent || ''

describe('CommandPalette.vue', () => {
  beforeEach(() => {
    // Teleport 挂到 body，用例之间要清干净，否则上一个面板还在
    document.body.innerHTML = ''
  })

  it('打开后列出页面导航，且焦点在输入框', async () => {
    mountPalette()
    await flushPromises()
    expect(bodyText()).toContain('态势总览')
    expect(bodyText()).toContain('战术库')
    expect(document.activeElement?.tagName).toBe('INPUT')
  })

  it('输入关键词后只保留匹配的页面', async () => {
    mountPalette()
    await flushPromises()
    const input = document.querySelector('.rs-cmd__input')
    input.value = '战术'
    input.dispatchEvent(new Event('input'))
    await flushPromises()
    expect(bodyText()).toContain('战术库')
    expect(bodyText()).not.toContain('态势总览')
  })

  it('搜索接口的结果进入列表，并能跳到对应项目', async () => {
    const { router } = mountPalette()
    await flushPromises()
    const input = document.querySelector('.rs-cmd__input')
    input.value = '银行'
    input.dispatchEvent(new Event('input'))
    // 防抖 250ms
    await new Promise((r) => setTimeout(r, 320))
    await flushPromises()
    expect(bodyText()).toContain('某银行内网评估')
    expect(bodyText()).toContain('SQL 注入')

    const item = [...document.querySelectorAll('.rs-cmd__item')]
      .find((el) => el.textContent.includes('某银行内网评估'))
    item.click()
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/v2/projects/7')
    expect(panelOpen()).toBe(false)
  })

  it('↑↓ 改变选中项，Enter 执行', async () => {
    const { router } = mountPalette({
      actions: [{ key: 'new-project', label: '新建项目', desc: '建一个项目', run: () => {} }],
    })
    await flushPromises()
    const panel = document.querySelector('.rs-cmd__panel')

    // 第一项是「新建项目」，第二项是「态势总览」（/v2）
    panel.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
    await flushPromises()
    panel.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/v2')
    expect(panelOpen()).toBe(false)
  })

  it('Esc 关闭面板', async () => {
    mountPalette()
    await flushPromises()
    const panel = document.querySelector('.rs-cmd__panel')
    panel.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    await flushPromises()
    expect(panelOpen()).toBe(false)
  })
})