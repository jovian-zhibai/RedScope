<!--
  DS · 趋势折线/面积图
  纯 SVG，不引图表库：一屏里只需要「趋势方向 + 量级」，不需要 ECharts 的交互复杂度。
  ECharts 留给真正需要交互的图（网络拓扑、ATT&CK 热力）。

  用法：
    <RsTrendChart :series="[{ label: '新增漏洞', points: [3,5,2,...] }]" :labels="['11-24', ...]" />
-->
<template>
  <figure class="rs-trend">
    <figcaption v-if="title" class="rs-trend__cap">
      <span class="rs-trend__title">{{ title }}</span>
      <span v-if="hint" class="rs-trend__hint">{{ hint }}</span>
    </figcaption>

    <div class="rs-trend__plot" :style="{ height: height + 'px' }">
      <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" role="img" :aria-label="ariaLabel">
        <!-- 横向参考线 4 条 -->
        <g class="rs-trend__grid">
          <line v-for="(g, i) in gridY" :key="i" :x1="0" :x2="W" :y1="g" :y2="g" />
        </g>

        <!-- 面积 + 折线 -->
        <template v-for="(s, si) in paths" :key="si">
          <path v-if="s.area" :d="s.area" :fill="s.color" class="rs-trend__area" />
          <path :d="s.line" :stroke="s.color" class="rs-trend__line" />
        </template>

        <!-- 末点：让「现在是什么水平」一眼可见 -->
        <circle v-if="paths.length" :cx="lastX" :cy="paths[0].lastY" r="2.5" :fill="paths[0].color" />

        <!-- 每天一个透明热区，hover 显示数值 -->
        <g>
          <rect
            v-for="(p, i) in firstPoints"
            :key="'h' + i"
            :x="xAt(i) - slotW / 2"
            :y="0"
            :width="slotW"
            :height="H"
            fill="transparent"
          >
            <title>{{ labels[i] || '' }}：{{ p }}</title>
          </rect>
        </g>
      </svg>
    </div>

    <div class="rs-trend__axis">
      <span v-for="(l, i) in axisLabels" :key="i">{{ l }}</span>
    </div>

    <div v-if="series.length > 1" class="rs-trend__legend">
      <span v-for="(s, i) in paths" :key="i" class="rs-trend__key">
        <i :style="{ background: s.color }" />{{ series[i].label }}
      </span>
    </div>
  </figure>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  title: { type: String, default: '' },
  hint: { type: String, default: '' },
  /** [{ label, points: number[], tone?: 'accent'|'danger'|'warning'|'success' }] */
  series: { type: Array, default: () => [] },
  labels: { type: Array, default: () => [] },
  height: { type: Number, default: 120 },
})

// viewBox 固定宽高，靠 preserveAspectRatio 拉伸 —— 线宽会被拉伸，用 vector-effect 抵消
const W = 300
const H = 100
const PAD = 6

const toneColor = {
  accent: 'var(--rs-accent)',
  danger: 'var(--rs-danger)',
  warning: 'var(--rs-warning)',
  success: 'var(--rs-success)',
  violet: 'var(--rs-violet)',
}

const gridY = computed(() => [0.25, 0.5, 0.75, 1].map((r) => PAD + (H - PAD * 2) * r))

const firstPoints = computed(() => props.series[0]?.points || [])
const maxV = computed(() => {
  const all = props.series.flatMap((s) => s.points || [])
  return Math.max(1, ...all)
})
const slotW = computed(() => W / Math.max(1, firstPoints.value.length - 1))

const xAt = (i) => (firstPoints.value.length <= 1 ? W / 2 : (W / (firstPoints.value.length - 1)) * i)
const yAt = (v) => H - PAD - ((v || 0) / maxV.value) * (H - PAD * 2)

const paths = computed(() =>
  props.series.map((s) => {
    const pts = s.points || []
    if (!pts.length) return { line: '', area: '', color: 'transparent', lastY: H }
    const line = pts.map((v, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(' ')
    const area = `${line} L${xAt(pts.length - 1).toFixed(1)},${H} L${xAt(0).toFixed(1)},${H} Z`
    return {
      line,
      area,
      color: toneColor[s.tone] || toneColor.accent,
      lastY: yAt(pts[pts.length - 1]),
    }
  }),
)

const lastX = computed(() => xAt(Math.max(0, firstPoints.value.length - 1)))

/** 轴上只放首/中/末三个，避免标签打架 */
const axisLabels = computed(() => {
  const l = props.labels
  if (!l.length) return []
  if (l.length <= 3) return l
  return [l[0], l[Math.floor(l.length / 2)], l[l.length - 1]]
})

const ariaLabel = computed(() => {
  const total = firstPoints.value.reduce((a, b) => a + b, 0)
  return `${props.title || '趋势图'}，共 ${firstPoints.value.length} 个数据点，合计 ${total}`
})
</script>

<style scoped>
.rs-trend { margin: 0; }

.rs-trend__cap {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-8);
}

.rs-trend__title {
  font-size: var(--rs-fs-body);
  font-weight: 600;
  color: var(--rs-text-primary);
}

.rs-trend__hint {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-trend__plot {
  width: 100%;
  position: relative;
}

.rs-trend__plot svg {
  display: block;
  width: 100%;
  height: 100%;
  overflow: visible;
}

.rs-trend__grid line {
  stroke: var(--rs-border-subtle);
  stroke-width: 1;
  vector-effect: non-scaling-stroke;
}

.rs-trend__line {
  fill: none;
  stroke-width: 2;
  stroke-linejoin: round;
  stroke-linecap: round;
  vector-effect: non-scaling-stroke;
}

.rs-trend__area {
  opacity: 0.12;
}

.rs-trend__axis {
  display: flex;
  justify-content: space-between;
  margin-top: var(--rs-space-6);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.rs-trend__legend {
  display: flex;
  gap: var(--rs-space-12);
  margin-top: var(--rs-space-6);
}

.rs-trend__key {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-4);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
}

.rs-trend__key i {
  width: 8px;
  height: 2px;
  border-radius: var(--rs-r-pill);
}
</style>