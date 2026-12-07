<template>
  <div class="dash">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">态势总览</h2>
        <p class="rs-page-head__desc">
          先看「现在该处理什么」，再看趋势。最后同步 <span class="rs-mono">{{ lastSync }}</span>。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="loadAll" :loading="loading">刷新</el-button>
        <el-button @click="$emit('quick-create')">新建项目</el-button>
        <el-button type="primary" @click="showQuickScan = true">快速扫描</el-button>
      </div>
    </div>

    <div v-if="loadError" class="rs-banner rs-banner--danger">
      <span class="rs-banner__label">数据没取到</span>
      <span class="rs-banner__text">{{ loadError }}</span>
    </div>

    <!-- ── 作战焦点：一句话说清「现在在打什么、还差什么」 ── -->
    <section class="dash-focus" aria-label="作战焦点">
      <div class="dash-focus__left">
        <span class="dash-focus__eyebrow">作战焦点</span>
        <el-select
          v-model="focusProjectId"
          placeholder="全部项目"
          clearable
          size="small"
          class="dash-focus__select"
        >
          <el-option v-for="p in projectOptions" :key="p.id" :value="p.id" :label="p.name" />
        </el-select>
        <span class="dash-focus__line">{{ focusLine }}</span>
      </div>

      <div class="dash-focus__right">
        <template v-if="attention.length">
          <button
            v-for="a in attention"
            :key="a.key"
            type="button"
            class="dash-chip"
            :class="`is-${a.tone}`"
            @click="$router.push(a.go)"
          >
            {{ a.label }}
            <span class="dash-chip__n">{{ a.count }}</span>
          </button>
        </template>
        <span v-else class="dash-focus__calm">没有到期授权、失败扫描或待处理的严重漏洞</span>
      </div>
    </section>

    <div class="dash-grid">
      <!-- ── 左：主数字（一个英雄号 + 三个次级） ── -->
      <aside class="dash-rail" aria-label="关键指标">
        <article class="dash-hero" :class="`is-${hero.tone}`">
          <span class="dash-hero__label">{{ hero.label }}</span>
          <div class="dash-hero__value">
            {{ hero.value }}<span v-if="hero.unit" class="dash-hero__unit">{{ hero.unit }}</span>
          </div>
          <RsTrendChart
            v-if="hero.spark && hero.spark.length > 1"
            :series="[{ points: hero.spark, tone: hero.tone }]"
            :height="40"
          />
          <span class="dash-hero__note">{{ hero.note }}</span>
          <el-button
            v-if="hero.action"
            size="small"
            class="dash-hero__action"
            @click="$router.push(hero.action.to)"
          >{{ hero.action.label }}</el-button>
        </article>

        <article v-for="k in secondaryKpis" :key="k.key" class="dash-kpi" :class="`is-${k.tone}`">
          <span class="dash-kpi__label">{{ k.label }}</span>
          <div class="dash-kpi__row">
            <span class="dash-kpi__value">{{ k.value }}<span v-if="k.unit" class="dash-kpi__unit">{{ k.unit }}</span></span>
            <RsTrendChart
              v-if="k.spark && k.spark.length > 1"
              :series="[{ points: k.spark, tone: k.tone }]"
              :height="24"
              class="dash-kpi__spark"
            />
          </div>
          <span class="dash-kpi__note">{{ k.note }}</span>
        </article>

        <div class="dash-sys">
          <div class="dash-sys__row">
            <span class="dash-sys__name">PostgreSQL</span>
            <span class="rs-status" :class="health.database === 'ok' ? 'done' : 'failed'">
              {{ health.database === 'ok' ? '正常' : '连接失败' }}
            </span>
          </div>
          <div class="dash-sys__row">
            <span class="dash-sys__name">Redis</span>
            <span class="rs-status" :class="health.redis === 'ok' ? 'done' : 'failed'">
              {{ health.redis === 'ok' ? '正常' : '连接失败' }}
            </span>
          </div>
          <div class="dash-sys__row">
            <span class="dash-sys__name">扫描队列</span>
            <span class="rs-status" :class="activeScans.length ? 'running' : 'skipped'">
              {{ activeScans.length ? activeScans.length + ' 个运行中' : '空闲' }}
            </span>
          </div>
        </div>
      </aside>

      <!-- ── 中：趋势满宽，下面并排「扫描健康度」与「严重度分布」 ── -->
      <main class="dash-main">
        <section class="dash-card">
          <div class="dash-card__head">
            <div>
              <h3 class="dash-card__title">近 {{ rangeDays }} 天新增漏洞</h3>
              <p class="dash-card__sub">
                按发现日期统计 · {{ scopeNote }}
              </p>
            </div>
            <div class="dash-range" role="group" aria-label="时间范围">
              <button
                v-for="d in RANGE_OPTIONS"
                :key="d"
                type="button"
                class="dash-range__btn"
                :class="{ 'is-on': rangeDays === d }"
                :aria-pressed="rangeDays === d"
                @click="rangeDays = d"
              >{{ d }} 天</button>
            </div>
          </div>

          <RsState
            :state="trendState"
            :error="loadError"
            title="还没有足够的时间序列"
            description="漏洞带发现时间后才会出趋势。跑一轮扫描就有了。"
            loading-title="正在汇总漏洞时间线…"
            inline
            @retry="loadAll"
          >
            <RsTrendChart
              :series="[
                { label: '新增漏洞', points: trend.series, tone: 'accent' },
                { label: '其中严重/高危', points: trend.criticalSeries, tone: 'danger' },
              ]"
              :labels="trend.labels"
              :height="150"
            />
          </RsState>
        </section>

        <div class="dash-pair">
          <!-- 扫描健康度：回答「引擎到底跑起来了没有」 -->
          <section class="dash-card">
            <div class="dash-card__head">
              <div>
                <h3 class="dash-card__title">扫描健康度</h3>
                <p class="dash-card__sub">{{ scanHealth.caption }}</p>
              </div>
              <el-button text size="small" @click="$router.push('/v2/scanning')">全部 →</el-button>
            </div>

            <div class="dash-scan">
              <div class="dash-scan__rate">
                <span class="dash-scan__value" :class="scanHealth.rateClass">{{ scanHealth.rate }}<span class="dash-scan__unit">%</span></span>
                <span class="dash-scan__label">完成率</span>
              </div>
              <div class="dash-scan__facts">
                <span><b class="rs-text-success">{{ scanHealth.completed }}</b> 完成</span>
                <span><b class="rs-text-danger">{{ scanHealth.failed }}</b> 失败/中止</span>
                <span><b>{{ scanHealth.running }}</b> 运行中</span>
              </div>
            </div>

            <div v-if="scanHealth.recent.length" class="dash-scan__strip" role="img" :aria-label="scanHealth.caption">
              <button
                v-for="s in scanHealth.recent"
                :key="s.id"
                type="button"
                class="dash-scan__cell"
                :class="`is-${scanHealth.statusTone(s.status)}`"
                :title="`${s.task_name} · ${scanStatusLabel[s.status] || s.status} · ${dateOf(s)} · 发现 ${s.vulns_found || 0}`"
                @click="openScan(s)"
              />
            </div>
            <p v-else class="rs-hint">还没有扫描记录。先建项目 → 起一轮扫描，这里会显示每一轮的结果。</p>

            <div v-if="scanHealth.lastFailure" class="dash-scan__fail">
              <div class="dash-scan__fail-head">
                <span class="rs-text-warning">最近一次失败：{{ scanHealth.lastFailure.task_name }}</span>
                <span class="rs-mono">{{ dateOf(scanHealth.lastFailure) }}</span>
                <el-button text size="small" type="primary" @click="openScan(scanHealth.lastFailure)">看日志</el-button>
              </div>
              <p v-if="scanHealth.lastFailure.fail_reason" class="dash-scan__fail-why" :title="scanHealth.lastFailure.fail_reason">
                {{ scanHealth.lastFailure.fail_reason }}
              </p>
            </div>
          </section>

          <!-- 严重度分布 -->
          <section class="dash-card">
            <div class="dash-card__head">
              <div>
                <h3 class="dash-card__title">严重度分布</h3>
                <p class="dash-card__sub">{{ distributionCaption }}</p>
              </div>
            </div>
            <RsState v-if="!scopedFindings.length && !loading" state="empty" title="还没有漏洞数据" inline bare />
            <RsDistBar v-else :items="sevItems" />
          </section>
        </div>
      </main>

      <!-- ── 右：活动流（扫描与漏洞合成一条时间线） ── -->
      <aside class="dash-feed" aria-label="活动流">
        <div class="dash-feed__head">
          <span class="dash-feed__title">活动流</span>
          <span class="rs-count" :class="{ alert: activeScans.length }">{{ feed.length }}</span>
        </div>

        <RsState
          v-if="!feed.length"
          state="empty"
          title="暂时没有动静"
          description="扫描开始、漏洞入库之后，这里会按时间倒序出现。"
          inline
          bare
        />
        <ol v-else class="dash-feed__list">
          <li v-for="(it, i) in feed" :key="i" class="dash-feed__item" :class="`is-${it.tone}`">
            <button type="button" class="dash-feed__btn" @click="it.go && it.go()">
              <span class="dash-feed__dot" aria-hidden="true" />
              <span class="dash-feed__body">
                <span class="dash-feed__label">{{ it.label }}</span>
                <span class="dash-feed__text rs-ellipsis">{{ it.text }}</span>
              </span>
              <span class="rs-mono dash-feed__time">{{ it.time }}</span>
            </button>
          </li>
        </ol>
      </aside>
    </div>

    <el-dialog v-model="showQuickScan" title="快速扫描" width="560px" class="rs-dialog--md">
      <el-form :model="scanForm" label-width="100px">
        <el-form-item label="选择项目" required>
          <el-select v-model="scanForm.project_id" placeholder="选择项目" class="rs-w-full">
            <el-option v-for="proj in projectOptions" :key="proj.id" :value="proj.id" :label="proj.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标" required>
          <el-input
            v-model="scanForm.targetsText"
            type="textarea"
            :rows="4"
            class="rs-textarea--code"
            placeholder="每行一个目标&#10;http://192.168.1.100:8080&#10;10.0.0.0/24&#10;example.com"
          />
        </el-form-item>
        <el-form-item label="扫描策略">
          <el-radio-group v-model="scanForm.strategy">
            <el-radio-button value="quick">快速</el-radio-button>
            <el-radio-button value="standard">标准</el-radio-button>
            <el-radio-button value="deep">深度</el-radio-button>
          </el-radio-group>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showQuickScan = false">取消</el-button>
        <el-button type="primary" @click="startQuickScan" :loading="scanning">
          {{ scanning ? '正在创建…' : '开始扫描' }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../../stores/api'
import { RsState, RsTrendChart, RsDistBar } from '../../components/ui'

const router = useRouter()

const RANGE_OPTIONS = [7, 14, 30]
const rangeDays = ref(14)
const scanStatusLabel = {
  pending: '排队中',
  running: '运行中',
  completed: '已完成',
  failed: '失败',
  stopped: '已中止',
}

const stats = ref({ activeProjects: 0, totalFindings: 0, criticalHigh: 0, fixRate: 0 })
const findingStats = ref({ total: 0, critical: 0, high: 0 })
const recentProjects = ref([])
const projectOptions = ref([])
const activeScans = ref([])
const recentFindings = ref([])
const allFindings = ref([])
const allScans = ref([])
const health = ref({ database: 'ok', redis: 'ok' })
const focusProjectId = ref(null)

const showQuickScan = ref(false)
const scanning = ref(false)
const scanForm = ref({ project_id: null, targetsText: '', strategy: 'standard' })
const lastSync = ref('—')
const loading = ref(true)
const loadError = ref('')

/* ── 作用域：全部项目 / 单个项目 ─────────────────────────────
   只做本地过滤，不加接口参数。标注口径比数字好看重要 ——
   /global/findings 只返回最近 100 条，/global/scans 最近 50 条，
   所以凡是基于样本算出来的数字，说明里都要写清样本量。 */
const scopedFindings = computed(() =>
  focusProjectId.value ? allFindings.value.filter((f) => f.project_id === focusProjectId.value) : allFindings.value,
)
const scopedScans = computed(() =>
  focusProjectId.value ? allScans.value.filter((s) => s.project_id === focusProjectId.value) : allScans.value,
)
const scopedRecentFindings = computed(() =>
  focusProjectId.value
    ? recentFindings.value.filter((f) => f.project_id === focusProjectId.value)
    : recentFindings.value,
)
const scopedActiveScans = computed(() =>
  focusProjectId.value ? activeScans.value.filter((s) => s.project_id === focusProjectId.value) : activeScans.value,
)

const focusedProject = computed(() =>
  focusProjectId.value ? projectOptions.value.find((p) => p.id === focusProjectId.value) : null,
)

const sampleLimited = computed(() => findingStats.value.total > allFindings.value.length)
const scopeNote = computed(() => {
  if (focusProjectId.value) return `该项目最近 ${scopedFindings.value.length} 条（全局样本 ${allFindings.value.length} 条）`
  return sampleLimited.value
    ? `按最近 ${allFindings.value.length} 条统计（共 ${findingStats.value.total} 条）`
    : `共 ${allFindings.value.length} 条`
})
const distributionCaption = computed(() =>
  focusProjectId.value
    ? `该项目最近 ${scopedFindings.value.length} 条`
    : sampleLimited.value
      ? `最近 ${allFindings.value.length} 条（共 ${findingStats.value.total} 条）`
      : `全部 ${allFindings.value.length} 条`,
)

/* ── 授权剩余天数：实战模式下这是合规红线 ── */
const authDaysLeft = computed(() => {
  const end = focusedProject.value?.auth_end_date
  if (!end) return null
  const t = new Date(`${end}T23:59:59`).getTime()
  return Math.ceil((t - Date.now()) / 86400000)
})

const focusLine = computed(() => {
  const p = focusedProject.value
  if (!p) {
    const proj = stats.value.activeProjects
    const scans = activeScans.value.length
    return `${proj} 个项目 · ${findingStats.value.total} 条漏洞 · ${scans ? scans + ' 轮扫描进行中' : '当前没有扫描在跑'}`
  }
  const parts = [p.client_name || '未填客户名', p.mode === 'combat' ? '实战' : p.mode === 'range' ? '靶场' : '研究']
  if (p.auth_end_date) {
    const d = authDaysLeft.value
    parts.push(d === null ? '' : d < 0 ? `授权已过期 ${-d} 天` : `授权剩 ${d} 天`)
  }
  parts.push(`${p.asset_count ?? 0} 个资产`, `${p.finding_count ?? 0} 条漏洞`)
  return parts.filter(Boolean).join(' · ')
})

/* ── 主数字 ─────────────────────────────────────────────── */
function dailySeries(items, pickValue, days = rangeDays.value) {
  const buckets = new Array(days).fill(0)
  const labels = []
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(today.getTime() - i * 86400000)
    labels.push(`${d.getMonth() + 1}/${d.getDate()}`)
  }
  for (const it of items) {
    const raw = it.created_at || it.found_at || it.discovered_at
    if (!raw) continue
    const t = new Date(raw)
    if (Number.isNaN(t.getTime())) continue
    t.setHours(0, 0, 0, 0)
    const diff = Math.round((today.getTime() - t.getTime()) / 86400000)
    if (diff >= 0 && diff < days) buckets[days - 1 - diff] += pickValue ? pickValue(it) : 1
  }
  return { series: buckets, labels }
}

const isCritHigh = (f) => f.severity === 'critical' || f.severity === 'high'
const unfixedCritHigh = computed(() => scopedFindings.value.filter((f) => isCritHigh(f) && f.fix_status !== 'fixed'))

const pendingRetestCount = computed(
  () => scopedFindings.value.filter((f) => f.fix_status === 'retest_pending' || f.fix_status === 'reopen').length,
)

const hero = computed(() => {
  const spark = dailySeries(scopedFindings.value, (f) => (isCritHigh(f) ? 1 : 0)).series
  const scoped = !!focusProjectId.value
  const value = scoped
    ? scopedFindings.value.filter(isCritHigh).length
    : stats.value.criticalHigh
  return {
    label: scoped ? '该项目 严重 / 高危' : '严重 / 高危',
    value,
    unit: '条',
    tone: 'danger',
    spark,
    note: `${unfixedCritHigh.value.length} 条未修复 · 其中 ${pendingRetestCount.value} 条待复测`,
    action: pendingRetestCount.value
      ? {
          label: `去复测队列（${pendingRetestCount.value}）`,
          to: focusProjectId.value
            ? `/v2/projects/${focusProjectId.value}/findings?queue=retest`
            : '/v2/vulns',
        }
      : null,
  }
})


const scanHealth = computed(() => {
  const items = scopedScans.value
  const finished = items.filter((s) => s.status === 'completed' || s.status === 'failed' || s.status === 'stopped')
  const completed = items.filter((s) => s.status === 'completed').length
  const failed = items.filter((s) => s.status === 'failed' || s.status === 'stopped').length
  const running = items.filter((s) => s.status === 'running' || s.status === 'pending').length
  const rate = finished.length ? Math.round((completed / finished.length) * 100) : null
  const lastFailure = items.find((s) => s.status === 'failed' || s.status === 'stopped') || null
  return {
    completed,
    failed,
    running,
    rate: rate === null ? '—' : rate,
    rateClass: rate === null ? '' : rate >= 80 ? 'is-good' : rate >= 50 ? 'is-mid' : 'is-bad',
    recent: items.slice(0, 12),
    lastFailure,
    caption: focusProjectId.value
      ? `该项目最近 ${items.length} 轮扫描`
      : `最近 ${items.length} 轮扫描（全局最新 50 轮内）`,
    statusTone: (s) =>
      s === 'completed' ? 'ok' : s === 'failed' || s === 'stopped' ? 'bad' : s === 'running' || s === 'pending' ? 'run' : 'idle',
  }
})

/* 修复率：全局用后端给的准数；选中项目时后端没有分项目口径，
   就按当前样本算，并把「按 N 条」写进说明 —— 不能拿全局 8% 冒充项目修复率。 */
const scopedFixRate = computed(() => {
  const list = scopedFindings.value
  if (!list.length) return null
  const fixed = list.filter((f) => f.fix_status === 'fixed').length
  return Math.round((fixed / list.length) * 100)
})

const secondaryKpis = computed(() => [
  {
    key: 'fix',
    label: focusProjectId.value ? '该项目修复率' : '修复率',
    value: focusProjectId.value ? (scopedFixRate.value ?? '—') : stats.value.fixRate,
    unit: focusProjectId.value && scopedFixRate.value === null ? '' : '%',
    tone: 'success',
    spark: null,
    note: focusProjectId.value
      ? `按最近 ${scopedFindings.value.length} 条算`
      : stats.value.totalFindings
        ? `${stats.value.totalFindings} 条漏洞中已修复的比例`
        : '暂无数据',
  },
  {
    key: 'scan',
    label: '扫描完成率',
    value: scanHealth.value.rate,
    unit: scanHealth.value.rate === '—' ? '' : '%',
    tone: 'accent',
    spark: null,
    note: `${scanHealth.value.completed} 完成 / ${scanHealth.value.failed} 失败`,
  },
  {
    key: 'recent',
    label: `近 ${rangeDays.value} 天新增`,
    value: trend.value.series.reduce((a, b) => a + b, 0),
    unit: '条',
    tone: 'warning',
    spark: trend.value.series,
    note: trend.value.delta >= 0 ? `较前 ${trend.value.half} 天 +${trend.value.delta}%` : `较前 ${trend.value.half} 天 ${trend.value.delta}%`,
  },
])

const trend = computed(() => {
  const days = rangeDays.value
  const all = dailySeries(scopedFindings.value, null, days)
  const crit = dailySeries(scopedFindings.value, (f) => (isCritHigh(f) ? 1 : 0), days)
  // 对比窗口跟着区间走：区间一半比前一半，不再永远是「7 天 vs 7 天」
  const half = Math.floor(days / 2)
  const recent = all.series.slice(-half).reduce((a, b) => a + b, 0)
  const previous = all.series.slice(0, half).reduce((a, b) => a + b, 0)
  const delta = previous ? Math.round(((recent - previous) / previous) * 100) : recent > 0 ? 100 : 0
  return { series: all.series, criticalSeries: crit.series, labels: all.labels, delta, half }
})

const sevItems = computed(() => {
  const acc = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of scopedFindings.value) if (acc[f.severity] !== undefined) acc[f.severity]++
  return [
    { label: '严重', value: acc.critical, tone: 'danger' },
    { label: '高危', value: acc.high, tone: 'warning' },
    { label: '中危', value: acc.medium, tone: 'accent' },
    { label: '低危', value: acc.low, tone: 'success' },
  ]
})

const trendState = computed(() => {
  if (loading.value) return 'loading'
  if (loadError.value) return 'error'
  return trend.value.series.some((v) => v > 0) ? 'ready' : 'empty'
})

/* ── 需要关注：只列「现在能动手」的事 ───────────────────── */
const attention = computed(() => {
  const out = []
  const projects = focusedProject.value ? [focusedProject.value] : stats.value.activeProjects && projectOptions.value.length
    ? projectOptions.value
    : recentProjects.value

  if (!focusProjectId.value) {
    const now = Date.now()
    const soon = now + 7 * 86400000
    const dated = projects.filter((p) => p.auth_end_date)
    const expired = dated.filter((p) => new Date(`${p.auth_end_date}T23:59:59`).getTime() < now)
    if (expired.length) out.push({ key: 'expired', label: '授权已过期', count: expired.length, tone: 'danger', go: '/v2/projects' })
    const expiring = dated.filter((p) => {
      const t = new Date(`${p.auth_end_date}T23:59:59`).getTime()
      return t >= now && t <= soon
    })
    if (expiring.length) out.push({ key: 'expiring', label: '7 天内到期', count: expiring.length, tone: 'warning', go: '/v2/projects' })
  } else if (authDaysLeft.value !== null && authDaysLeft.value < 0) {
    // 已过期才有 chip；「还剩几天」上面那行态势已经写了，再出现一次会读成「有 N 个项目」
    out.push({
      key: 'expired',
      label: '授权已过期（天）',
      count: Math.abs(authDaysLeft.value),
      tone: 'danger',
      go: `/v2/projects/${focusProjectId.value}`,
    })
  }

  if (unfixedCritHigh.value.length) {
    out.push({
      key: 'critical',
      label: '严重/高危未修复',
      count: unfixedCritHigh.value.length,
      tone: 'danger',
      go: focusProjectId.value ? `/v2/projects/${focusProjectId.value}/findings` : '/v2/vulns',
    })
  }

  const pendingRetest = scopedFindings.value.filter((f) => f.fix_status === 'retest_pending' || f.fix_status === 'reopen')
  if (pendingRetest.length) {
    out.push({
      key: 'retest',
      label: '等待复测',
      count: pendingRetest.length,
      tone: 'accent',
      go: focusProjectId.value ? `/v2/projects/${focusProjectId.value}/findings` : '/v2/vulns',
    })
  }

  const failedScans = scopedScans.value.filter((s) => s.status === 'failed' || s.status === 'stopped')
  if (failedScans.length) {
    out.push({ key: 'scan-failed', label: '扫描失败', count: failedScans.length, tone: 'warning', go: '/v2/scanning' })
  }

  if (scopedActiveScans.value.length) {
    out.push({ key: 'running', label: '扫描进行中', count: scopedActiveScans.value.length, tone: 'accent', go: '/v2/scanning' })
  }

  return out
})

/* ── 活动流：运行中扫描 + 最近漏洞，按时间倒序 ───────────── */
const feed = computed(() => {
  const items = []
  for (const s of scopedActiveScans.value) {
    items.push({
      tone: 'warning',
      label: '扫描中',
      text: `${s.task_name}（${s.progress || 0}%）`,
      time: '现在',
      ts: Date.now(),
      go: () => router.push(`/v2/projects/${s.project_id}/scanning`),
    })
  }
  for (const f of scopedRecentFindings.value.slice(0, 10)) {
    const raw = f.created_at || f.found_at
    items.push({
      tone: isCritHigh(f) ? 'danger' : 'accent',
      label: isCritHigh(f) ? `新漏洞 · ${f.severity === 'critical' ? '严重' : '高危'}` : '新漏洞',
      text: `${f.title}${f.host ? ' · ' + f.host : ''}`,
      time: raw ? String(raw).replace('T', ' ').slice(5, 16) : '—',
      ts: raw ? new Date(raw).getTime() : 0,
      go: () => router.push(f.project_id ? `/v2/projects/${f.project_id}/findings` : '/v2/vulns'),
    })
  }
  return items.sort((a, b) => b.ts - a.ts).slice(0, 12)
})

function dateOf(x) {
  const raw = x.created_at || x.finished_at || x.found_at || x.discovered_at
  return raw ? String(raw).replace('T', ' ').slice(5, 16) : '—'
}

const openScan = (s) => router.push(`/v2/projects/${s.project_id}/scanning`)

const startQuickScan = async () => {
  if (!scanForm.value.project_id) { ElMessage.warning('请选择项目'); return }
  const targets = scanForm.value.targetsText.split('\n').map((s) => s.trim()).filter(Boolean)
  if (!targets.length) { ElMessage.warning('请输入至少一个目标'); return }
  scanning.value = true
  try {
    await api.post(`/projects/${scanForm.value.project_id}/scans`, {
      task_name: `快速扫描 - ${new Date().toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })}`,
      scan_strategy: scanForm.value.strategy,
      targets,
    })
    showQuickScan.value = false
    ElMessage.success('扫描任务已创建')
    router.push(`/v2/projects/${scanForm.value.project_id}/scanning`)
  } catch (e) {
    const detail = e.response?.data?.detail
    ElMessage.error(detail?.message || detail || '创建失败')
  } finally { scanning.value = false }
}

const loadAll = async () => {
  loading.value = true
  loadError.value = ''
  const tasks = []

  tasks.push(api.get('/dashboard/summary').then((res) => {
    stats.value.activeProjects = res.active_projects
    stats.value.totalFindings = res.total_findings
    stats.value.criticalHigh = res.critical_high
    stats.value.fixRate = res.fix_rate
    recentProjects.value = res.recent_projects || []
    activeScans.value = res.active_scans || []
    recentFindings.value = res.recent_findings || []
  }).catch((e) => { loadError.value = e.response?.data?.detail || e.friendlyMessage || '请求失败' }))

  // 趋势、分布、扫描健康度都要完整列表：summary 只给最近几条
  tasks.push(api.get('/global/findings').then((r) => {
    allFindings.value = r.items || []
    if (r.stats) findingStats.value = r.stats
  }).catch(() => {}))
  // 项目下拉要全量项目，不能只给 summary 的前 10 个
  tasks.push(api.get('/projects').then((r) => { projectOptions.value = r.items || [] }).catch(() => {}))
  tasks.push(api.get('/global/scans').then((r) => { allScans.value = r.items || [] }).catch(() => {}))
  tasks.push(api.get('/health').then((r) => { health.value = r }).catch(() => {}))

  await Promise.all(tasks)
  loading.value = false
  lastSync.value = new Date().toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
}

onMounted(loadAll)
</script>

<style scoped>
/* ── 作战焦点条 ── */
.dash-focus {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--rs-space-12);
  padding: var(--rs-space-8) var(--rs-space-12);
  margin-bottom: var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.dash-focus__left,
.dash-focus__right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
  min-width: 0;
}

.dash-focus__eyebrow {
  font-size: var(--rs-fs-label);
  font-weight: 600;
  letter-spacing: 0.06em;
  color: var(--rs-text-tertiary);
  white-space: nowrap;
}

.dash-focus__select { width: 200px; }

.dash-focus__line {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  min-width: 0;
}

.dash-focus__calm {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.dash-chip {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-6);
  padding: var(--rs-space-4) var(--rs-space-12);
  border-radius: var(--rs-r-pill);
  border: 1px solid var(--rs-border-subtle);
  background: var(--rs-bg-card);
  font-family: inherit;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-chip:hover { border-color: var(--rs-accent); }

.dash-chip.is-danger { background: var(--rs-danger-dim); border-color: var(--rs-danger); color: var(--rs-danger); }
.dash-chip.is-warning { background: var(--rs-warning-dim); border-color: var(--rs-warning); color: var(--rs-warning); }
.dash-chip.is-accent { background: var(--rs-accent-dim); border-color: var(--rs-accent); color: var(--rs-accent); }

.dash-chip__n {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-weight: 700;
}

/* ── 网格 ── */
.dash-grid {
  display: grid;
  grid-template-columns: 240px minmax(0, 1fr) 292px;
  gap: var(--rs-space-12);
  align-items: start;
}

/* ── 左轨：英雄号 + 三个次级 ── */
.dash-rail {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-8);
  position: sticky;
  top: 0;
}

.dash-hero {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  padding: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.dash-hero__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.dash-hero__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric-lg);
  font-weight: 700;
  line-height: 1.02;
  color: var(--rs-text-primary);
  white-space: nowrap;
}

.dash-hero.is-danger .dash-hero__value { color: var(--rs-danger); }
.dash-hero.is-warning .dash-hero__value { color: var(--rs-warning); }
.dash-hero.is-accent .dash-hero__value { color: var(--rs-accent); }

.dash-hero__unit {
  margin-left: 2px;
  font-size: var(--rs-fs-meta);
  font-weight: 500;
  color: var(--rs-text-tertiary);
}

.dash-hero__action {
  align-self: flex-start;
  margin-top: var(--rs-space-4);
}

.dash-hero__note {
  font-size: var(--rs-fs-label);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-tertiary);
}

.dash-kpi {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  padding: var(--rs-space-8) var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.dash-kpi__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.dash-kpi__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
  min-width: 0;
}

.dash-kpi__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric);
  font-weight: 600;
  line-height: 1.1;
  color: var(--rs-text-primary);
  white-space: nowrap;
}

.dash-kpi.is-danger .dash-kpi__value { color: var(--rs-danger); }
.dash-kpi.is-warning .dash-kpi__value { color: var(--rs-warning); }
.dash-kpi.is-success .dash-kpi__value { color: var(--rs-success); }
.dash-kpi.is-accent .dash-kpi__value { color: var(--rs-accent); }

.dash-kpi__unit {
  margin-left: 1px;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.dash-kpi__spark { flex: none; width: 64px; }

.dash-kpi__note {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.dash-sys {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-6);
  padding: var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.dash-sys__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
}

.dash-sys__name { font-size: var(--rs-fs-meta); color: var(--rs-text-secondary); }

/* ── 中区 ── */
.dash-main {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-12);
  min-width: 0;
}

.dash-card {
  padding: var(--rs-space-16);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  min-width: 0;
}

.dash-card__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-12);
}

.dash-card__title {
  margin: 0;
  font-size: var(--rs-fs-body);
  font-weight: 600;
  color: var(--rs-text-primary);
  line-height: var(--rs-lh-tight);
}

.dash-card__sub {
  margin-top: 2px;
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.dash-pair {
  display: grid;
  grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr);
  gap: var(--rs-space-12);
  align-items: start;
}

/* ── 扫描健康度 ── */
.dash-scan {
  display: flex;
  align-items: baseline;
  gap: var(--rs-space-16);
  flex-wrap: wrap;
  margin-bottom: var(--rs-space-12);
}

.dash-scan__rate { display: flex; align-items: baseline; gap: var(--rs-space-4); }

.dash-scan__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric);
  font-weight: 700;
  line-height: 1;
  color: var(--rs-text-primary);
}

.dash-scan__value.is-good { color: var(--rs-success); }
.dash-scan__value.is-mid { color: var(--rs-warning); }
.dash-scan__value.is-bad { color: var(--rs-danger); }

.dash-scan__unit { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }
.dash-scan__label { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.dash-scan__facts {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-12);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.dash-scan__facts b { font-family: var(--rs-font-mono); font-variant-numeric: tabular-nums; color: var(--rs-text-secondary); }

.dash-scan__strip { display: flex; gap: 3px; flex-wrap: wrap; }

.dash-scan__cell {
  width: 14px;
  height: 26px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: var(--rs-r-1);
  background: var(--rs-bg-hover);
  cursor: pointer;
  transition: transform var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-scan__cell:hover { transform: translateY(-2px); }
.dash-scan__cell:focus-visible { outline: none; border-color: var(--rs-border-focus); box-shadow: var(--rs-shadow-glow); }

.dash-scan__cell.is-ok { background: var(--rs-success); opacity: 0.75; }
.dash-scan__cell.is-bad { background: var(--rs-danger); opacity: 0.85; }
.dash-scan__cell.is-run { background: var(--rs-warning); }
.dash-scan__cell.is-idle { background: var(--rs-bg-hover); border-color: var(--rs-border-subtle); }

.dash-scan__fail { margin: var(--rs-space-8) 0 0; }

.dash-scan__fail-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
  font-size: var(--rs-fs-meta);
}

.dash-scan__fail-head .rs-mono { color: var(--rs-text-tertiary); }

/* 失败原因可能是一整段引擎输出，最多两行，完整内容在 title 里 */
.dash-scan__fail-why {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  margin: var(--rs-space-4) 0 0;
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

/* 时间范围切换：只影响趋势与「近 N 天新增」，不改任何计数口径 */
.dash-range {
  display: inline-flex;
  gap: 2px;
  padding: 2px;
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.dash-range__btn {
  padding: 2px var(--rs-space-8);
  border: 0;
  border-radius: var(--rs-r-1);
  background: transparent;
  color: var(--rs-text-tertiary);
  font-family: inherit;
  font-size: var(--rs-fs-label);
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in),
    color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-range__btn:hover { color: var(--rs-text-secondary); }

.dash-range__btn.is-on {
  background: var(--rs-bg-elevated);
  color: var(--rs-text-primary);
  font-weight: 600;
}

.dash-range__btn:focus-visible { outline: none; box-shadow: var(--rs-shadow-glow); }

/* ── 活动流 ── */
.dash-feed {
  display: flex;
  flex-direction: column;
  padding: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  position: sticky;
  top: 0;
  max-height: calc(100vh - 80px);
  overflow: hidden;
}

.dash-feed__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: var(--rs-space-8);
}

.dash-feed__title {
  font-size: var(--rs-fs-meta);
  font-weight: 600;
  color: var(--rs-text-secondary);
}

.dash-feed__list {
  display: flex;
  flex-direction: column;
  gap: 1px;
  margin: 0;
  padding: 0;
  list-style: none;
  overflow-y: auto;
}

.dash-feed__btn {
  display: grid;
  grid-template-columns: 8px minmax(0, 1fr) auto;
  align-items: baseline;
  gap: var(--rs-space-8);
  width: 100%;
  padding: var(--rs-space-6) var(--rs-space-4);
  background: none;
  border: 0;
  border-radius: var(--rs-r-1);
  text-align: left;
  font-family: inherit;
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-feed__btn:hover { background: var(--rs-bg-hover); }

.dash-feed__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--rs-text-placeholder);
  align-self: center;
}

.dash-feed__item.is-danger .dash-feed__dot { background: var(--rs-danger); }
.dash-feed__item.is-warning .dash-feed__dot { background: var(--rs-warning); }
.dash-feed__item.is-accent .dash-feed__dot { background: var(--rs-accent); }

.dash-feed__body {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.dash-feed__label { font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); }
.dash-feed__text { font-size: var(--rs-fs-meta); color: var(--rs-text-primary); }
.dash-feed__time { font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); white-space: nowrap; }

@media (max-width: 1440px) {
  .dash-grid { grid-template-columns: 208px minmax(0, 1fr) 252px; }
}

@media (max-width: 1180px) {
  .dash-grid { grid-template-columns: minmax(0, 1fr); }
  .dash-rail { position: static; flex-direction: row; flex-wrap: wrap; }
  .dash-hero, .dash-kpi { flex: 1 1 200px; }
  .dash-pair { grid-template-columns: minmax(0, 1fr); }
  .dash-feed { position: static; max-height: none; }
}

@media (prefers-reduced-motion: reduce) {
  .dash-chip, .dash-scan__cell, .dash-feed__btn, .dash-range__btn { transition: none; }
  .dash-scan__cell:hover { transform: none; }
}
</style>