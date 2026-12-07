<template>
  <div class="ac-page">
    <div class="ac-toolbar">
      <div>
        <h2 class="ac-title">攻击链</h2>
        <p class="ac-sub">
          规则引擎推导：入口 → 突破口 → 立足点 → 横向。
          <span v-if="chain" class="ac-badge" :class="'conf-' + chain.confidence">
            置信度 {{ chain.confidence }}
          </span>
        </p>
      </div>
      <div class="ac-actions">
        <el-button :loading="loading" type="primary" @click="build">
          {{ chain && chain.nodes.length ? '重新推导' : '推导攻击链' }}
        </el-button>
      </div>
    </div>

    <el-alert
      v-if="error"
      type="error"
      :closable="false"
      :title="error"
      show-icon
      class="rs-mb-12"
    />

    <!-- 还没推导：以前这里是一片空白，只有右上角一个按钮 -->
    <div v-if="!chain" class="ac-empty">
      <p class="ac-empty-title">还没有本次推导</p>
      <p class="ac-empty-hint">点「推导攻击链」按当前资产与漏洞算一次；历史记录在下方，可以直接点开看文本结论。</p>
    </div>

    <!-- 空状态：明确说清为什么没有链路，不编内容 -->
    <div v-if="chain && chain.nodes.length === 0" class="ac-empty">
      <p class="ac-empty-title">没有可推导的攻击链</p>
      <p class="ac-empty-hint">{{ chain.summary }}</p>
      <ul class="ac-empty-list">
        <li>资产：需要至少一个 Web 端口（80 / 443 / 8080 / 8088 …）</li>
        <li>漏洞：需要至少一条高危或可利用类型（RCE / SQLi / 弱口令 …）</li>
        <li>作战：已控主机和凭据复用会补全「立足点 → 横向」</li>
      </ul>
    </div>

    <!-- 图 -->
    <div v-if="chain && chain.nodes.length" class="ac-canvas-wrap">
      <svg :width="svgW" :height="svgH" class="ac-canvas">
        <defs>
          <marker id="ac-arrow" markerWidth="9" markerHeight="9" refX="8" refY="3"
                  orient="auto" markerUnits="strokeWidth">
            <path d="M0,0 L0,6 L8,3 z" fill="var(--rs-text-tertiary)" />
          </marker>
        </defs>

        <!-- 边 -->
        <g v-for="(e, i) in edges" :key="'e' + i">
          <path :d="e.path" class="ac-edge" marker-end="url(#ac-arrow)" />
          <text :x="e.labelX" :y="e.labelY" class="ac-edge-label">{{ e.label }}</text>
        </g>

        <!-- 节点 -->
        <g v-for="n in nodes" :key="n.id" :transform="`translate(${n.x},${n.y})`" class="ac-node-group">
          <rect :width="NODE_W" :height="NODE_H" rx="5" class="ac-node" :class="'k-' + n.kind" />
          <text x="10" y="20" class="ac-node-kind">{{ kindLabel(n.kind) }}</text>
          <text x="10" y="40" class="ac-node-label">{{ truncate(n.label, 16) }}</text>
          <text v-if="n.detail" x="10" y="57" class="ac-node-detail">{{ truncate(n.detail, 17) }}</text>
          <circle v-if="n.severity" :cx="NODE_W - 10" cy="10" r="4"
                  :fill="severityColor(n.severity)" />
          <title>{{ n.label }}{{ n.detail ? ' — ' + n.detail : '' }}</title>
        </g>
      </svg>
    </div>

    <!-- 图例 -->
    <div v-if="chain && chain.nodes.length" class="ac-legend">
      <span class="ac-lg"><i class="dot k-entry"></i>入口</span>
      <span class="ac-lg"><i class="dot k-target"></i>突破口</span>
      <span class="ac-lg"><i class="dot k-foothold"></i>立足点</span>
      <span class="ac-lg"><i class="dot k-lateral"></i>横向</span>
      <span class="ac-lg-sep"></span>
      <span class="ac-lg"><i class="sev-dot is-critical"></i>严重</span>
      <span class="ac-lg"><i class="sev-dot is-warning"></i>高危</span>
      <span class="ac-lg"><i class="sev-dot is-warning"></i>中危</span>
    </div>

    <!-- 文本版（报告里也用这个） -->
    <div v-if="chain && chain.nodes.length" class="ac-text">
      <div class="ac-text-head">
        <span>路径明细</span>
        <span class="ac-text-tip">source: {{ chain.source }}</span>
      </div>
      <pre class="ac-pre">{{ textOutput }}</pre>
    </div>

    <!-- 历史 -->
    <div v-if="history.length" class="ac-history">
      <div class="ac-text-head"><span>历史推导记录</span></div>
      <button
        v-for="h in history"
        :key="h.id"
        type="button"
        class="ac-history-item"
        :class="{ 'is-open': selectedHistory && selectedHistory.id === h.id }"
        @click="toggleHistory(h)"
      >
        <span class="ac-h-name">{{ h.chain_name }}</span>
        <span class="ac-h-sev" :class="'sev-' + h.combined_severity">{{ h.combined_severity }}</span>
        <span class="ac-h-time">{{ (h.created_at || '').replace('T', ' ').slice(0, 16) }}</span>
      </button>

      <!-- 点开的是文本结论：列表接口只存 description，没有存图结构 -->
      <div v-if="selectedHistory" class="ac-history-detail">
        <div class="ac-text-head">
          <span>{{ selectedHistory.chain_name }}</span>
          <el-button size="small" text type="primary" @click="selectedHistory = null">收起</el-button>
        </div>
        <pre class="rs-code">{{ selectedHistory.description || '这条记录没有文本结论' }}</pre>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import api from '../stores/api.js'

const route = useRoute()
const projectId = computed(() => route.params.id)

const loading = ref(false)
const error = ref('')
const chain = ref(null)
const textOutput = ref('')
const history = ref([])
const selectedHistory = ref(null)
// 列表接口只返回描述，图结构没有落库，所以历史只展开文本，不假装能重画图
const toggleHistory = (h) => { selectedHistory.value = selectedHistory.value?.id === h.id ? null : h }

const NODE_W = 150
const NODE_H = 68
const COL_GAP = 210
const ROW_GAP = 92
const PAD = 28

const KIND_ORDER = { entry: 0, target: 1, foothold: 2, lateral: 3, impact: 4 }

function kindLabel(k) {
  return { entry: '入口', target: '突破口', foothold: '立足点', lateral: '横向', impact: '影响' }[k] || k
}

function severityColor(s) {
  return { critical: 'var(--rs-danger)', high: 'var(--rs-warning)', medium: 'var(--rs-warning)', low: 'var(--rs-success)', info: 'var(--rs-text-secondary)' }[s] || 'var(--rs-text-secondary)'
}

function truncate(s, n) {
  s = String(s || '')
  return s.length > n ? s.slice(0, n - 1) + '…' : s
}

// 分层布局：按 kind 分列，同列纵向排
const nodes = computed(() => {
  const list = (chain.value?.nodes || []).slice()
  const byKind = {}
  for (const n of list) {
    (byKind[n.kind] = byKind[n.kind] || []).push(n)
  }
  const out = []
  const kinds = Object.keys(byKind).sort((a, b) => (KIND_ORDER[a] ?? 9) - (KIND_ORDER[b] ?? 9))
  kinds.forEach((kind, col) => {
    byKind[kind].forEach((n, row) => {
      out.push({ ...n, x: PAD + col * COL_GAP, y: PAD + row * ROW_GAP })
    })
  })
  return out
})

const svgW = computed(() => {
  const cols = new Set(nodes.value.map(n => Math.round((n.x - PAD) / COL_GAP))).size || 1
  // 右侧多留 40px：最后一列节点的文字（尤其是「凭据复用」这类长标签）
  // 会顶到画布边缘，看起来像被切掉
  return PAD * 2 + (cols - 1) * COL_GAP + NODE_W + 40
})

const svgH = computed(() => {
  const rows = {}
  for (const n of nodes.value) {
    const col = Math.round((n.x - PAD) / COL_GAP)
    rows[col] = Math.max(rows[col] || 0, n.y)
  }
  const maxY = Math.max(0, ...Object.values(rows))
  return maxY + NODE_H + PAD * 2
})

const edges = computed(() => {
  const pos = {}
  for (const n of nodes.value) pos[n.id] = n
  return (chain.value?.edges || [])
    .filter(e => pos[e.from] && pos[e.to])
    .map(e => {
      const a = pos[e.from]
      const b = pos[e.to]
      const x1 = a.x + NODE_W
      const y1 = a.y + NODE_H / 2
      const x2 = b.x
      const y2 = b.y + NODE_H / 2
      const mx = (x1 + x2) / 2
      return {
        ...e,
        path: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`,
        labelX: mx,
        labelY: (y1 + y2) / 2 - 4,
      }
    })
})

async function build() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.post(`/projects/${projectId.value}/ai/build-attack-chain`, {})
    chain.value = res.graph || null
    textOutput.value = res.attack_path || (res.graph?.summary ?? '')
    await loadHistory()
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '推导失败'
  } finally {
    loading.value = false
  }
}

async function loadHistory() {
  try {
    const res = await api.get(`/projects/${projectId.value}/attack-chains`)
    history.value = res.items || []
  } catch {
    history.value = []
  }
}

onMounted(async () => {
  await loadHistory()
  // 有历史就先用最近一次的文本，图需要点「推导」重新生成
})
</script>

<style scoped>
.sev-dot { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }
.sev-dot.is-critical { background: var(--rs-danger); }
.sev-dot.is-warning { background: var(--rs-warning); }

.ac-page { padding: 4px; }
.ac-toolbar { display: flex; align-items: flex-start; justify-content: space-between; margin-bottom: 12px; }
.ac-title { margin: 0; font-size: 16px; font-weight: 700; }
.ac-sub { margin: 4px 0 0; font-size: 12px; color: var(--rs-text-secondary, var(--rs-text-secondary)); }
.ac-badge { display: inline-block; margin-left: 6px; padding: 1px 6px; border-radius: 3px; font-size: 11px; }
.conf-high { background: var(--rs-success-dim); color: var(--rs-success); }
.conf-medium { background: var(--rs-warning-dim); color: var(--rs-warning); }
.conf-low { background: var(--rs-bg-card); color: var(--rs-text-secondary); }
.conf-none { background: var(--rs-bg-card); color: var(--rs-text-secondary); }

.ac-empty { padding: 32px 24px; border: 1px dashed var(--rs-border, var(--rs-border-subtle)); border-radius: 6px; }
.ac-empty-title { margin: 0 0 6px; font-size: 14px; font-weight: 600; }
.ac-empty-hint { margin: 0 0 12px; color: var(--rs-text-secondary, var(--rs-text-secondary)); font-size: 13px; }
.ac-empty-list { margin: 0; padding-left: 18px; font-size: 12px; color: var(--rs-text-secondary, var(--rs-text-secondary)); line-height: 1.9; }

.ac-canvas-wrap { overflow-x: auto; border: 1px solid var(--rs-border, var(--rs-border-subtle)); border-radius: 6px; background: rgba(255,255,255,0.01); }
.ac-canvas { display: block; }
.ac-edge { fill: none; stroke: var(--rs-text-tertiary); stroke-width: 1.4; opacity: 0.75; }
.ac-edge-label { font-size: 10px; fill: var(--rs-text-secondary, var(--rs-text-secondary)); text-anchor: middle; }
.ac-node { fill: rgba(255,255,255,0.03); stroke: var(--rs-border-subtle); stroke-width: 1; }
.ac-node.k-entry { stroke: var(--rs-accent); }
.ac-node.k-target { stroke: var(--rs-danger); }
.ac-node.k-foothold { stroke: var(--rs-warning); }
.ac-node.k-lateral { stroke: var(--rs-violet); }
.ac-node-kind { font-size: 9px; fill: var(--rs-text-secondary, var(--rs-text-secondary)); letter-spacing: 0.5px; }
.ac-node-label { font-size: 12px; fill: var(--rs-text, var(--rs-text-primary)); font-weight: 600; }
.ac-node-detail { font-size: 10px; fill: var(--rs-text-secondary, var(--rs-text-secondary)); }

.ac-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 14px; margin-top: 10px; font-size: 11px; color: var(--rs-text-secondary, var(--rs-text-secondary)); }
.ac-lg { display: inline-flex; align-items: center; gap: 5px; }
.ac-lg .dot { width: 8px; height: 8px; border-radius: 2px; border: 1.5px solid; }
.ac-lg .dot.k-entry { border-color: var(--rs-accent); }
.ac-lg .dot.k-target { border-color: var(--rs-danger); }
.ac-lg .dot.k-foothold { border-color: var(--rs-warning); }
.ac-lg .dot.k-lateral { border-color: var(--rs-violet); }
.ac-lg .sev-dot { width: 7px; height: 7px; border-radius: 50%; }
.ac-lg-sep { width: 1px; height: 12px; background: var(--rs-border, var(--rs-border-subtle)); }

.ac-text { margin-top: 12px; border: 1px solid var(--rs-border, var(--rs-border-subtle)); border-radius: 6px; }
.ac-text-head { display: flex; justify-content: space-between; padding: 8px 12px; border-bottom: 1px solid var(--rs-border, var(--rs-border-subtle)); font-size: 12px; font-weight: 600; }
.ac-text-tip { font-weight: 400; color: var(--rs-text-secondary, var(--rs-text-secondary)); font-size: 11px; }
.ac-pre { margin: 0; padding: 12px; font-size: 12px; line-height: 1.8; white-space: pre-wrap; font-family: var(--rs2-mono, ui-monospace, monospace); }

.ac-history { margin-top: 16px; }
.ac-history-item {
  display: flex;
  gap: var(--rs-space-12);
  align-items: center;
  width: 100%;
  padding: var(--rs-space-6) var(--rs-space-4);
  border: 0;
  border-bottom: 1px solid var(--rs-border-subtle);
  background: transparent;
  text-align: left;
  font-family: inherit;
  font-size: var(--rs-fs-meta);
  color: inherit;
  cursor: pointer;
}

.ac-history-item:hover { background: var(--rs-bg-hover); }
.ac-history-item.is-open { background: var(--rs-accent-dim); }

.ac-history-detail { margin-top: var(--rs-space-8); }
.ac-h-name { flex: 1; }
.ac-h-sev { padding: 1px 6px; border-radius: 3px; font-size: 11px; }
.sev-critical { background: var(--rs-danger-dim); color: var(--rs-danger); }
.sev-high { background: var(--rs-warning-dim); color: var(--rs-warning); }
.sev-medium { background: var(--rs-warning-dim); color: var(--rs-warning); }
.ac-h-time { color: var(--rs-text-secondary, var(--rs-text-secondary)); }
</style>
