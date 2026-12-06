import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'

import LoginV2 from '../views/v2/LoginV2.vue'

const router = createRouter({
  history: createMemoryHistory(),
  routes: [{ path: '/', component: { template: '<div />' } },
           { path: '/login', component: LoginV2 }],
})

describe('LoginV2.vue', () => {
  it('渲染用户名和密码输入框', () => {
    const wrapper = mount(LoginV2, { global: { plugins: [router, ElementPlus] } })
    expect(wrapper.text()).toContain('RED')
    expect(wrapper.text()).toContain('SCOPE')
    expect(wrapper.find('input').exists()).toBe(true)
  })

  it('有两个输入框（用户名 + 密码）', () => {
    const wrapper = mount(LoginV2, { global: { plugins: [router, ElementPlus] } })
    expect(wrapper.findAll('input').length).toBeGreaterThanOrEqual(2)
  })
})
