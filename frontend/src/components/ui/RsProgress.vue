<!--
  DS · 组件 7/8 — 长操作进度

  解决「转圈转 3 分钟没字」：告诉用户三件事 ——
    1. 现在在哪个阶段（phase）
    2. 已经跑了多久（已用）
    3. 大概还要多久（预计还需；没有预估就明说「时间不定」）

  超过 longThresholdMs（默认 30 秒）自动加一句「可以离开本页」，
  因为靶场自检 2-5 分钟、扫描 2-5 分钟，不该逼用户盯着。

  用法：
    <RsProgress phase="起容器" :percent="35" :eta-seconds="110"
                :started-at="startedAt" :log="logs"
                note="自检会真扫一轮，完成后自动清理容器" />
-->
<template>
  <div class="rs-progress" role="status" aria-live="polite">
    <div class="rs-progress__head">
      <span class="rs-progress__phase">{{ phaseLabel }}</span>
      <span class="rs-progress__time">{{ timeText }}</span>
    </div>

    <div
      :class="['rs-bar', { 'rs-bar--indeterminate': percent === null && state === 'running' }]"
      role="progressbar"
      :aria-valuenow="percent ?? undefined"
      aria-valuemin="0"
      aria-valuemax="100"
      :aria-label="phaseLabel"
    >
      <div
        :class="['rs-bar__fill', state === 'failed' ? 'danger' : state === 'done' ? 'success' : '']"
        :style="{ width: barWidth }"
      />
    </div>

    <p v-if="note" class="rs-progress__note">{{ note }}</p>

    <!-- 超过阈值：明确允许离开，并说明回来看哪里 -->
    <p v-if="detached" class="rs-progress__detached">
      <span aria-hidden="true">·</span>
      任务在后台继续，可以离开这一页；回来时进度会接着显示。
    </p>

    <pre v-if="logText" class="rs-progress__log">{{ logText }}</pre>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

const props = defineProps({
  /** 当前阶段名，例如「起容器」「扫一轮」「生成报告」 */
  phase: { type: String, default: '处理中' },
  /** 0-100；null 表示进度不确定（用扫光条） */
  percent: { type: Number, default: null },
  /** 预估剩余秒数；null 表示没有预估 */
  etaSeconds: { type: Number, default: null },
  /** 开始时间戳（Date.now()）；不传则组件挂载时自己记 */
  startedAt: { type: Number, default: null },
  /** 补充说明：这一步在做什么、能做什么 */
  note: { type: String, default: '' },
  /** 日志尾巴：字符串或字符串数组 */
  log: { type: [String, Array], default: '' },
  /** running / done / failed */
  state: {
    type: String,
    default: 'running',
    validator: (v) => ['running', 'done', 'failed'].includes(v),
  },
  /** 超过这个毫秒数就提示「可以离开本页」 */
  longThresholdMs: { type: Number, default: 30000 },
})

const now = ref(Date.now())
const localStart = ref(Date.now())
let timer = null

onMounted(() => {
  localStart.value = props.startedAt ?? Date.now()
  now.value = Date.now()
  timer = setInterval(() => {
    now.value = Date.now()
  }, 1000)
})

onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})

const startMs = computed(() => props.startedAt ?? localStart.value)
const elapsedSec = computed(() => Math.max(0, Math.floor((now.value - startMs.value) / 1000)))

/** 秒 → 1 分 40 秒 / 40 秒 */
function human(sec) {
  if (sec < 60) return `${sec} 秒`
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return s ? `${m} 分 ${s} 秒` : `${m} 分`
}

/** 秒 → 1:40 */
function clock(sec) {
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return `${m}:${String(s).padStart(2, '0')}`
}

const phaseLabel = computed(() => {
  if (props.state === 'done') return '已完成'
  if (props.state === 'failed') return '中断'
  return props.phase
})

const timeText = computed(() => {
  if (props.state !== 'running') {
    return props.state === 'done' ? `用时 ${clock(elapsedSec.value)}` : `停在 ${clock(elapsedSec.value)}`
  }
  const used = `已用 ${clock(elapsedSec.value)}`
  if (props.etaSeconds === null || props.etaSeconds === undefined) {
    return `${used} · 时间不定`
  }
  const remain = Math.max(0, props.etaSeconds - elapsedSec.value)
  return `${used} · 预计还需 ${human(remain)}`
})

const barWidth = computed(() => {
  if (props.state === 'done') return '100%'
  if (props.percent === null || props.percent === undefined) return '30%'
  return `${Math.min(100, Math.max(0, props.percent))}%`
})

const detached = computed(
  () => props.state === 'running' && elapsedSec.value * 1000 >= props.longThresholdMs,
)

const logText = computed(() => {
  const l = props.log
  if (!l) return ''
  return Array.isArray(l) ? l.slice(-8).join('\n') : String(l)
})
</script>