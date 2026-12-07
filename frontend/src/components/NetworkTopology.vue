<template>
  <div class="topology-container">
    <div class="rs-section">
      <div>
        <h3 class="rs-section__title">网络拓扑</h3>
        <p class="rs-section__hint">攻击机 → 代理节点 → 已控主机。节点颜色表示实时状态，连线标签是隧道工具。</p>
      </div>
      <el-button size="small" @click="loadData" :loading="loading">刷新</el-button>
    </div>

    <RsState
      v-if="!loading && !proxyChain.length && !hosts.length"
      state="empty"
      title="还没有可画的数据"
      description="拓扑由「作战管理」里的代理节点和已控主机生成。先加一个代理或一台已控主机，这里会自动出现链路。"
      action-text="去作战管理"
      inline
      @retry="loadData"
    />

    <div v-show="loading || proxyChain.length || hosts.length" ref="chartRef" class="rs-topo-chart" />

    <div v-if="loading" class="rs-hint" style="margin-top: 8px;">正在计算拓扑…</div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted, watch, nextTick } from 'vue'
import api from '../stores/api'
import { RsState } from './ui'

/** 从 :root 上取 token 的实际色值，图表 API 只吃具体颜色，不吃 var() */
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim()

const props = defineProps({ projectId: Number })
const chartRef = ref(null)
const proxyChain = ref([])
const hosts = ref([])
const loading = ref(true)
let chartInstance = null

const loadData = async () => {
  loading.value = true
  try {
    const [p, h] = await Promise.all([
      api.get(`/projects/${props.projectId}/ops/proxy`),
      api.get(`/projects/${props.projectId}/ops/hosts`),
    ])
    proxyChain.value = p.items || []
    hosts.value = h.items || []
    await nextTick()
    renderChart()
  } catch (e) {
    proxyChain.value = []
    hosts.value = []
  } finally {
    loading.value = false
  }
}

const renderChart = () => {
  if (!chartRef.value) return
  if (typeof echarts === 'undefined') {
    renderFallbackCanvas()
    return
  }

  if (chartInstance) chartInstance.dispose()
  chartInstance = echarts.init(chartRef.value, 'dark')

  const nodes = []
  const links = []

  nodes.push({ id: 'attacker', name: '攻击机', category: 0, symbolSize: 50, symbol: 'roundRect' })

  proxyChain.value.forEach((p, i) => {
    const nid = `proxy_${p.id || i}`
    nodes.push({
      id: nid, name: `${p.name}\n${p.host}:${p.port}`, category: 1,
      symbolSize: 40, symbol: 'diamond',
      itemStyle: { color: p.status === 'online' ? cssVar('--rs-success') : p.status === 'offline' ? cssVar('--rs-danger') : cssVar('--rs-warning') },
    })
    links.push({ source: i === 0 ? 'attacker' : `proxy_${proxyChain.value[i - 1].id || (i - 1)}`, target: nid, label: { show: true, formatter: p.tunnel_tool || p.proxy_type } })
  })

  hosts.value.forEach((h, i) => {
    const nid = `host_${h.id || i}`
    const color = h.access_level === 'domain_admin' ? 'var(--rs-danger)' : h.access_level === 'root' || h.access_level === 'system' ? 'var(--rs-warning)' : 'var(--rs-accent)'
    nodes.push({
      id: nid, name: `${h.ip}\n${h.hostname || ''}\n[${h.access_level}]`, category: 2,
      symbolSize: 35, symbol: 'rect',
      itemStyle: { color, opacity: h.status === 'active' ? 1 : 0.4 },
    })
    const lastProxy = proxyChain.value.length > 0 ? `proxy_${proxyChain.value[proxyChain.value.length - 1].id || (proxyChain.value.length - 1)}` : 'attacker'
    links.push({ source: lastProxy, target: nid, lineStyle: { type: 'dashed' } })
  })

  chartInstance.setOption({
    tooltip: { trigger: 'item' },
    legend: { data: ['攻击机', '代理节点', '已控主机'], textStyle: { color: 'var(--rs-text-tertiary)' } },
    series: [{
      type: 'graph', layout: 'force', roam: true, draggable: true,
      categories: [{ name: '攻击机' }, { name: '代理节点' }, { name: '已控主机' }],
      data: nodes, links,
      label: { show: true, fontSize: 10, color: 'var(--rs-border-strong)' },
      lineStyle: { color: 'var(--rs-text-tertiary)', width: 2, curveness: 0.1 },
      force: { repulsion: 300, edgeLength: [100, 200], gravity: 0.1 },
    }],
  })
}

const renderFallbackCanvas = () => {
  if (!chartRef.value) return
  const el = chartRef.value
  el.innerHTML = ''
  el.style.display = 'flex'
  el.style.flexDirection = 'column'
  el.style.alignItems = 'center'
  el.style.justifyContent = 'center'
  el.style.gap = '8px'

  const esc = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')

  const addNode = (emoji, label, detail, color) => {
    const d = document.createElement('div')
    d.style.cssText = `background: var(--rs-bg-card); border: 2px solid ${color}; border-radius: 10px; padding: 10px 20px; text-align: center; min-width: 140px;`
    d.innerHTML = `<div style="font-size:22px;">${esc(emoji)}</div><div style="font-weight:bold;font-size:12px;">${esc(label)}</div>${detail ? `<div style="font-size:11px;color:var(--rs-text-tertiary);">${esc(detail)}</div>` : ''}`
    el.appendChild(d)
  }
  const addEdge = (label) => {
    const d = document.createElement('div')
    d.style.cssText = 'text-align:center;'
    d.innerHTML = `<div style="width:2px;height:20px;background:var(--rs-text-tertiary);margin:0 auto;"></div><div style="font-size:11px;color:var(--rs-text-tertiary);">${esc(label || '↓')}</div>`
    el.appendChild(d)
  }

  addNode('💻', '攻击机', '', 'var(--rs-accent)')
  proxyChain.value.forEach(p => {
    addEdge(p.tunnel_tool || p.proxy_type)
    addNode('🔗', p.name, `${p.host}:${p.port}`, p.status === 'online' ? 'var(--rs-success)' : 'var(--rs-danger)')
  })
  if (hosts.value.length) {
    addEdge('')
    const grid = document.createElement('div')
    grid.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px;justify-content:center;'
    hosts.value.forEach(h => {
      const d = document.createElement('div')
      const color = h.access_level === 'domain_admin' ? 'var(--rs-danger)' : 'var(--rs-accent)'
      d.style.cssText = `background:var(--rs-bg-card);border:2px solid ${color};border-radius:8px;padding:8px 14px;text-align:center;`
      d.innerHTML = `<div style="font-size:18px;">🖥️</div><div style="font-weight:bold;font-size:11px;">${esc(h.ip)}</div><div style="font-size:10px;color:var(--rs-text-tertiary);">[${esc(h.access_level)}]</div>`
      grid.appendChild(d)
    })
    el.appendChild(grid)
  }
}

let resizeObs = null
onMounted(async () => {
  await loadData()
  resizeObs = new ResizeObserver(() => { if (chartInstance) chartInstance.resize() })
  if (chartRef.value) resizeObs.observe(chartRef.value)
})
onUnmounted(() => {
  if (chartInstance) chartInstance.dispose()
  if (resizeObs) resizeObs.disconnect()
})
</script>

<style scoped>
.topology-container { padding: 16px; }
</style>


<style scoped>
.rs-topo-chart {
  width: 100%;
  height: 500px;
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}
</style>
