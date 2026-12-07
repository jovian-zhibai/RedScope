import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'

import RsFacets from '../components/ui/RsFacets.vue'

const Harness = {
  components: { RsFacets },
  data: () => ({ pick: '' }),
  template: `<RsFacets v-model="pick" :items="[
    { label: '总数', value: 12 },
    { key: 'critical', label: '严重', value: 3, tone: 'danger' },
    { key: 'high', label: '高危', value: 4, tone: 'warning' },
  ]" />`,
}

describe('RsFacets.vue', () => {
  it('渲染标签与数字，纯展示项不可点击', () => {
    const wrapper = mount(Harness)
    const facets = wrapper.findAll('.rs-facet')
    expect(facets).toHaveLength(3)
    expect(facets[0].text()).toContain('总数')
    expect(facets[0].text()).toContain('12')
    expect(facets[0].attributes('disabled')).toBeDefined()
  })

  it('点一次进入选中态，再点一次取消', async () => {
    const wrapper = mount(Harness)
    const critical = wrapper.findAll('.rs-facet')[1]

    await critical.trigger('click')
    expect(wrapper.vm.pick).toBe('critical')
    expect(wrapper.findAll('.rs-facet')[1].classes()).toContain('is-on')

    await wrapper.findAll('.rs-facet')[1].trigger('click')
    expect(wrapper.vm.pick).toBe('')
    expect(wrapper.findAll('.rs-facet')[1].classes()).not.toContain('is-on')
  })

  it('选中项带 aria-pressed，键盘可达', async () => {
    const wrapper = mount(Harness)
    await wrapper.findAll('.rs-facet')[2].trigger('click')
    const high = wrapper.findAll('.rs-facet')[2]
    expect(high.attributes('aria-pressed')).toBe('true')
    expect(high.element.tagName).toBe('BUTTON')
  })
})