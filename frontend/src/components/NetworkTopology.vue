<template>
  <div class="topo">
    <div class="rs-section">
      <div>
        <h3 class="rs-section__title">网络拓扑</h3>
        <p class="rs-section__hint">
          攻击机 → 代理节点 → 已控主机。节点形状区分角色，颜色表示实时状态，连线上的标签是隧道工具。
        </p>
      </div>
      <el-button size="small" :loading="loading" @click="loadData">刷新</el-button>
    </div>

    <RsState
      v-if="loadError"
      state="error"
      :error="loadError"
      error-title="拓扑数据没取到"
      description="代理节点和已控主机都需要后端可达。修好之后点重试，别当成「没有数据」。"
      inline
      @retry="loadData"
    />

    <template v-else>
      <RsFacets v-if="!loading && (proxyChain.length || hosts.length)" :items="facetItems" label="拓扑统计" />

      <RsState
        v-if="!loading && !proxyChain.length && !hosts.length"
        state="empty"
        title="还没有可画的数据"
        description="拓扑由「作战管理」里的代理节点和已控主机生成。先加一个代理或一台已控主机，这里会自动出现链路。"
        action-text="去作战管理"
        inline
        @action="$router.push(`/v2/projects/${projectId}/operations`)"
      />

      <div
        v-show="loading || proxyChain.length || hosts.length"
        ref="chartRef"
        class="rs-topo-chart"
        role="img"
        :aria-label="chartSummary"
      />

      <p v-if="loading" class="rs-hint" role="status">正在计算拓扑…</p>
    </template>

    <!-- 目标路由查询：GET /projects/{id}/proxy-route
         现场常见问题「这台机器该走哪条链」，之前只能去翻代理配置。 -->
    <section class="rs-block topo-route">
      <div class="rs-section">
        <h3 class="rs-section__title">目标路由查询</h3>
        <span class="rs-section__hint">输入 IP，看它从哪条代理链出去</span>
      </div>

      <div class="rs-toolbar">
        <el-input
          v-model="routeTarget"
          placeholder="10.0.0.15"
          style="width: 240px;"
          clearable
          @keyup.enter="queryRoute"
        />
        <el-button :loading="routing" @click="queryRoute">查询路由</el-button>
        <span class="rs-toolbar__spacer" />
        <span class="rs-toolbar__hint">只匹配代理节点上配置的可达网段</span>
      </div>

      <RsState
        v-if="routeError"
        state="error"
        :error="routeError"
        error-title="路由查询失败"
        inline
        @retry="queryRoute"
      />
      <p v-else-if="routeResult && !routeResult.proxy_url" class="rs-hint">
        {{ routeResult.message || '该目标可直连，无需代理。' }}
      </p>
      <template v-else-if="routeResult">
        <div class="rs-fact-grid">
          <div class="rs-fact">
            <span class="rs-fact__label">出口代理</span>
            <span class="rs-fact__value rs-mono">{{ routeResult.proxy_url }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">链路长度</span>
            <span class="rs-fact__value">{{ routeResult.chain?.length || 0 }} 跳</span>
          </div>
        </div>
        <ol class="topo-chain">
          <li v-for="(hop, i) in routeResult.chain" :key="i" class="topo-chain__hop">
            <span class="topo-chain__index">{{ i + 1 }}</span>
            <span class="rs-mono">{{ hop }}</span>
          </li>
        </ol>
        <div v-if="routeResult.proxychains_config" class="topo-conf">
          <div class="rs-section">
            <span class="rs-section__title">proxychains 配置</span>
            <el-button size="small" text type="primary" @click="copyConf">复制</el-button>
          </div>
          <pre class="rs-code">{{ routeResult.proxychains_config }}</pre>
        </div>
      </template>
    </section>
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts/core'
import { GraphChart } from 'echarts/charts'
import { TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import api from '../stores/api'
import { RsState, RsFacets } from './ui'

// 按需引入：全量 echarts 是 ~1MB，这一页只用得到关系图 + 提示框
echarts.use([GraphChart, TooltipComponent, LegendComponent, CanvasRenderer])

const props = defineProps({ projectId: Number })

const chartRef = ref(null)
const proxyChain = ref([])
const hosts = ref([])
const loading = ref(true)
const loadError = ref('')
const routeTarget = ref('')
const routeResult = ref(null)
const routeError = ref('')
const routing = ref(false)

let chartInstance = null
let resizeObs = null
let themeObs = null

/** 图表 API 只吃具体色值，不吃 var() —— 从 :root 上现取 */
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim()

const accessColor = (level) => {
  if (level === 'domain_admin') return cssVar('--rs-danger')
  if (level === 'root' || level === 'system') return cssVar('--rs-warning')
  return cssVar('--rs-accent')
}

const facetItems = computed(() => [
  { label: '代理节点', value: proxyChain.value.length },
  { label: '已控主机', value: hosts.value.length, tone: 'accent' },
  {
    label: '高权限主机',
    value: hosts.value.filter((h) => ['domain_admin', 'root', 'system'].includes(h.access_level)).length,
    tone: 'danger',
  },
])

const chartSummary = computed(
  () => `网络拓扑：${proxyChain.value.length} 个代理节点，${hosts.value.length} 台已控主机`,
)

const loadData = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const [proxyRes, hostRes] = await Promise.all([
      api.get(`/projects/${props.projectId}/ops/proxy`),
      api.get(`/projects/${props.projectId}/ops/hosts`),
    ])
    proxyChain.value = proxyRes.items || []
    hosts.value = hostRes.items || []
    await nextTick()
    renderChart()
  } catch (e) {
    // 之前这里把错误吞掉、直接显示空态 —— 用户会以为没数据，实际是接口挂了
    loadError.value = e.response?.data?.detail || e.friendlyMessage || e.message || '加载拓扑失败'
    proxyChain.value = []
    hosts.value = []
  } finally {
    loading.value = false
  }
}

function buildGraph() {
  const nodes = []
  const links = []
  const textColor = cssVar('--rs-text-secondary')
  const lineColor = cssVar('--rs-text-tertiary')
  const surfaceColor = cssVar('--rs-bg-card')
  const borderColor = cssVar('--rs-border-strong')

  nodes.push({
    id: 'attacker',
    name: '攻击机',
    category: 0,
    symbolSize: 56,
    symbol: 'roundRect',
    itemStyle: { color: cssVar('--rs-accent'), borderColor, borderWidth: 1 },
    label: { show: true, position: 'bottom', color: textColor, fontSize: 11, formatter: '攻击机' },
  })

  let prevId = 'attacker'
  proxyChain.value.forEach((p, i) => {
    const id = `proxy_${p.id ?? i}`
    const online = p.status === 'online'
    nodes.push({
      id,
      name: p.name || `代理 ${i + 1}`,
      category: 1,
      symbolSize: 44,
      symbol: 'diamond',
      itemStyle: {
        color: online ? cssVar('--rs-success') : p.status === 'offline' ? cssVar('--rs-danger') : cssVar('--rs-warning'),
        borderColor,
        borderWidth: 1,
        opacity: online ? 1 : 0.55,
      },
      label: {
        show: true,
        position: 'bottom',
        color: textColor,
        fontSize: 11,
        formatter: `${p.name || `代理 ${i + 1}`}\n${p.host || ''}:${p.port || ''}`,
      },
    })
    links.push({
      source: prevId,
      target: id,
      lineStyle: { color: lineColor, width: 1.5, curveness: 0.08 },
      label: {
        show: true,
        formatter: p.tunnel_tool || p.proxy_type || '',
        color: textColor,
        fontSize: 10,
        backgroundColor: surfaceColor,
        padding: [2, 4],
        borderRadius: 2,
      },
    })
    prevId = id
  })

  hosts.value.forEach((h, i) => {
    const id = `host_${h.id ?? i}`
    const color = accessColor(h.access_level)
    nodes.push({
      id,
      name: h.hostname || h.ip || `主机 ${i + 1}`,
      category: 2,
      symbolSize: 38,
      symbol: 'rect',
      itemStyle: {
        color: 'transparent',
        borderColor: color,
        borderWidth: 1.5,
        opacity: h.status === 'active' ? 1 : 0.45,
      },
      label: {
        show: true,
        position: 'bottom',
        color: textColor,
        fontSize: 10,
        formatter: `${h.ip || ''}\n${h.access_level || ''}`,
      },
    })
    links.push({
      source: prevId,
      target: id,
      lineStyle: { color: lineColor, width: 1, type: 'dashed', curveness: 0.08 },
    })
  })

  return { nodes, links, textColor, lineColor }
}

function renderChart() {
  if (!chartRef.value) return
  if (!proxyChain.value.length && !hosts.value.length) return

  if (!chartInstance) chartInstance = echarts.init(chartRef.value)
  const { nodes, links, textColor } = buildGraph()

  chartInstance.setOption(
    {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'item',
        backgroundColor: cssVar('--rs-bg-elevated'),
        borderColor: cssVar('--rs-border-strong'),
        textStyle: { color: cssVar('--rs-text-primary'), fontSize: 12 },
      },
      legend: {
        bottom: 0,
        icon: 'roundRect',
        itemWidth: 10,
        itemHeight: 10,
        textStyle: { color: textColor, fontSize: 11 },
        data: ['攻击机', '代理节点', '已控主机'],
      },
      series: [
        {
          type: 'graph',
          layout: 'force',
          roam: true,
          draggable: true,
          categories: [{ name: '攻击机' }, { name: '代理节点' }, { name: '已控主机' }],
          data: nodes,
          links,
          edgeSymbol: ['none', 'arrow'],
          edgeSymbolSize: 7,
          force: { repulsion: 420, edgeLength: [110, 190], gravity: 0.08 },
          emphasis: { focus: 'adjacency', lineStyle: { width: 2.5 } },
        },
      ],
    },
    true,
  )
  chartInstance.resize()
}

// 主题切换由 MutationObserver 兜住：ECharts 拿的是具体色值，不会跟着 CSS 变量变
const queryRoute = async () => {
  const target = routeTarget.value.trim()
  routeResult.value = null
  routeError.value = ''
  if (!target) {
    ElMessage.warning('请输入目标 IP')
    return
  }
  routing.value = true
  try {
    routeResult.value = await api.get(`/projects/${props.projectId}/proxy-route`, { params: { target } })
  } catch (e) {
    routeError.value = e.response?.data?.detail || e.friendlyMessage || '查询失败'
  } finally {
    routing.value = false
  }
}

const copyConf = async () => {
  try {
    await navigator.clipboard.writeText(routeResult.value?.proxychains_config || '')
    ElMessage.success('已复制 proxychains 配置')
  } catch {
    ElMessage.error('浏览器不允许写剪贴板，请手动选中复制')
  }
}

onMounted(async () => {
  await loadData()
  resizeObs = new ResizeObserver(() => chartInstance?.resize())
  if (chartRef.value) resizeObs.observe(chartRef.value)

  themeObs = new MutationObserver(() => {
    chartInstance?.dispose()
    chartInstance = null
    renderChart()
  })
  themeObs.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
})

onUnmounted(() => {
  chartInstance?.dispose()
  chartInstance = null
  resizeObs?.disconnect()
  themeObs?.disconnect()
})
</script>

<style scoped>
.topo { display: flex; flex-direction: column; gap: var(--rs-space-20); }

.rs-topo-chart {
  width: 100%;
  height: 460px;
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-3);
}

.topo-route { margin-top: var(--rs-space-8); }

.topo-chain {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--rs-space-8);
  margin: var(--rs-space-12) 0 0;
  padding: 0;
  list-style: none;
}

.topo-chain__hop {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-6);
  padding: var(--rs-space-4) var(--rs-space-8);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  font-size: var(--rs-fs-meta);
}

.topo-chain__index {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: var(--rs-accent-dim);
  color: var(--rs-accent);
  font-family: var(--rs-font-mono);
  font-size: 10px;
}

.topo-conf { margin-top: var(--rs-space-16); }

.topo-conf .rs-section { margin-bottom: var(--rs-space-8); }
</style>