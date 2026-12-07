<!--
  态势总览

  这一版换了「看什么」，不是换配色：
    · 旧版主数字是「严重/高危总数」+「修复率」—— 前者不是进度也不是风险，
      后者是客户整改的结果，红队控制不了，放首页等于让红队背不属于自己的锅
    · 新版按「先别出事 → 今天干什么 → 卡在哪 → 能不能打」四段组织

  四段：
    1 合规红线（授权过期 / 7 天内到期 / 实战未配范围 / 越界拦截）
    2 今日待办（待复测 / 未验证线索 / 待出报告 / 扫描失败）—— 全部可点直达
    3 项目交付看板（每个项目一行：授权剩几天、卡在哪个阶段、多少待复测）
    4 底部两栏（发现 vs 复测趋势 / 作战能力）
-->
<template>
  <div class="dash">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">态势总览</h2>
        <p class="rs-page-head__desc">
          先看会不会出事，再看今天该干什么。最后同步 <span class="rs-mono">{{ lastSync }}</span>。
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

    <!-- ── 1 合规红线 ── -->
    <section class="dash-strip" aria-label="合规红线">
      <span class="dash-strip__eyebrow">合规红线</span>
      <div class="dash-strip__body">
        <button
          v-for="c in compliance"
          :key="c.key"
          type="button"
          class="dash-alert"
          :class="`is-${c.tone}`"
          @click="$router.push(c.to)"
        >
          <span class="dash-alert__n">{{ c.count }}</span>
          <span class="dash-alert__label">{{ c.label }}</span>
        </button>
        <span v-if="!compliance.length" class="dash-strip__calm">
          没有过期授权、没有未配范围的实战项目、近 30 天没有越界拦截
        </span>
      </div>
    </section>

    <!-- ── 2 今日待办 ── -->
    <section class="dash-todos" aria-label="今日待办">
      <button v-for="t in todos" :key="t.key" type="button" class="dash-todo" @click="$router.push(t.to)">
        <span class="dash-todo__label">{{ t.label }}</span>
        <span class="dash-todo__value" :class="t.value ? `is-${t.tone}` : ''">{{ t.value }}</span>
        <span class="dash-todo__hint">{{ t.hint }}</span>
      </button>
    </section>

    <!-- ── 3 项目交付看板 ── -->
    <section class="dash-board" aria-label="项目交付">
      <div class="dash-board__head">
        <h3 class="dash-board__title">项目交付</h3>
        <span class="dash-board__sub">{{ projects.length }} 个项目 · 按最近活动排序</span>
      </div>

      <RsState
        v-if="!projects.length && !loading"
        state="empty"
        title="还没有项目"
        description="一个项目 = 一份授权 + 一个目标范围。建项目之后，资产、漏洞、扫描、报告都挂在它下面。"
        action-text="新建项目"
        inline
        bare
        @action="$emit('quick-create')"
      />

      <template v-else>
        <div class="dash-board__row dash-board__row--head" aria-hidden="true">
          <span>项目 / 客户</span>
          <span>模式</span>
          <span>授权</span>
          <span>阶段</span>
          <span class="is-num">资产</span>
          <span class="is-num">漏洞</span>
          <span class="is-num">待复测</span>
          <span>最近活动</span>
        </div>
        <button
          v-for="p in projects"
          :key="p.id"
          type="button"
          class="dash-board__row"
          @click="$router.push(`/v2/projects/${p.id}`)"
        >
          <span class="dash-board__name">
            <span class="rs-cell-title rs-ellipsis" :title="p.name">{{ p.name }}</span>
            <span class="rs-cell-sub">{{ p.client_name || '未填客户' }}</span>
          </span>
          <span class="rs-cell-sub">{{ modeLabel[p.mode] || p.mode }}</span>
          <span>
            <span class="rs-status" :class="authTone(p)">{{ authText(p) }}</span>
          </span>
          <span>
            <span class="dash-stage" :class="`is-${stageOf(p).key}`">{{ stageOf(p).label }}</span>
          </span>
          <span class="rs-num is-num">{{ p.asset_count ?? 0 }}</span>
          <span class="rs-num is-num">{{ p.finding_count ?? 0 }}</span>
          <span class="rs-num is-num" :class="{ 'rs-text-warning': p.retest_pending > 0 }">{{ p.retest_pending ?? 0 }}</span>
          <span class="rs-mono rs-cell-sub">{{ shortTime(p.last_activity) }}</span>
        </button>
      </template>
    </section>

    <!-- ── 4 底部：趋势 + 作战能力 ── -->
    <div class="dash-bottom">
      <section class="dash-panel">
        <div class="dash-panel__head">
          <div>
            <h3 class="dash-panel__title">近 {{ trendDays }} 天：发现 vs 复测</h3>
            <p class="dash-panel__sub">两条线的距离就是积压 —— 发现得多、复测跟不上，就是在欠账</p>
          </div>
          <div class="dash-range" role="group" aria-label="时间范围">
            <button
              v-for="d in RANGE_OPTIONS"
              :key="d"
              type="button"
              class="dash-range__btn"
              :class="{ 'is-on': trendDays === d }"
              :aria-pressed="trendDays === d"
              @click="setTrendDays(d)"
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
              { label: '新发现', points: trend.new, tone: 'accent' },
              { label: '已复测', points: trend.retested, tone: 'success' },
            ]"
            :labels="trend.labels"
            :height="156"
          />
        </RsState>
      </section>

      <section class="dash-panel">
        <div class="dash-panel__head">
          <div>
            <h3 class="dash-panel__title">作战能力</h3>
            <p class="dash-panel__sub">今天到底能不能打</p>
          </div>
        </div>

        <div class="dash-cap">
          <div class="dash-cap__row">
            <span class="dash-cap__name">扫描引擎</span>
            <span class="dash-cap__value">
              <b :class="engines.enabled ? '' : 'rs-text-danger'">{{ engines.enabled }}</b>
              <span class="rs-cell-sub"> / {{ engines.total }} 启用</span>
            </span>
          </div>
          <div class="dash-cap__row">
            <span class="dash-cap__name">扫描队列</span>
            <span class="rs-status" :class="queue.running ? 'running' : 'skipped'">
              {{ queue.running ? queue.running + ' 个运行中' : '空闲' }}
            </span>
          </div>
          <div class="dash-cap__row">
            <span class="dash-cap__name">数据库</span>
            <span class="rs-status" :class="health.database === 'ok' ? 'done' : 'failed'">
              {{ health.database === 'ok' ? '正常' : '连接失败' }}
            </span>
          </div>
          <div class="dash-cap__row">
            <span class="dash-cap__name">缓存</span>
            <span class="rs-status" :class="health.redis === 'ok' ? 'done' : 'failed'">
              {{ health.redis === 'ok' ? '正常' : '连接失败' }}
            </span>
          </div>
        </div>

        <div v-if="lastFailure" class="dash-cap__fail">
          <span class="rs-text-warning">最近一次扫描失败：{{ lastFailure.task_name }}</span>
          <p class="dash-cap__why" :title="lastFailure.fail_reason">{{ lastFailure.fail_reason }}</p>
        </div>
        <p v-else class="dash-cap__ok">最近没有失败的扫描任务</p>
      </section>
    </div>

    <el-dialog v-model="showQuickScan" title="快速扫描" width="560px" class="rs-dialog--md">
      <el-form :model="scanForm" label-width="100px">
        <el-form-item label="选择项目" required>
          <el-select v-model="scanForm.project_id" placeholder="选择项目" class="rs-w-full">
            <el-option v-for="p in projectOptions" :key="p.id" :value="p.id" :label="p.name" />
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
import { RsState, RsTrendChart } from '../../components/ui'

const router = useRouter()

const RANGE_OPTIONS = [7, 14, 30]
const modeLabel = { combat: '实战', range: '靶场', research: '研究' }

const loading = ref(true)
const loadError = ref('')
const lastSync = ref('—')

const summary = ref({})
const allProjects = ref([])
const findingStats = ref({ by_status: {}, unverified: 0 })
const reports = ref({ projects_without_report: 0, total: 0 })
const scans = ref([])
const plugins = ref({ enabled: 0, total: 0 })
const health = ref({ database: 'ok', redis: 'ok' })
const trend = ref({ labels: [], new: [], retested: [] })
const trendDays = ref(14)
const trendLoading = ref(false)

const showQuickScan = ref(false)
const scanning = ref(false)
const scanForm = ref({ project_id: null, targetsText: '', strategy: 'standard' })

const projectOptions = computed(() => allProjects.value)

/* ── 1 合规红线 ───────────────────────────────────────────
   这四件事会出事故：授权过期还打、范围没配就打、打到范围外。
   只有真的存在才出现，全 0 就给一句安心话。 */
const compliance = computed(() => {
  const out = []
  const now = Date.now()
  const soon = now + 7 * 86400000
  const dated = allProjects.value.filter((p) => p.auth_end_date)

  const expired = dated.filter((p) => new Date(`${p.auth_end_date}T23:59:59`).getTime() < now)
  if (expired.length) {
    out.push({ key: 'expired', label: '授权已过期', count: expired.length, tone: 'danger', to: '/v2/projects' })
  }
  const expiring = dated.filter((p) => {
    const t = new Date(`${p.auth_end_date}T23:59:59`).getTime()
    return t >= now && t <= soon
  })
  if (expiring.length) {
    out.push({ key: 'expiring', label: '7 天内到期', count: expiring.length, tone: 'warning', to: '/v2/projects' })
  }
  if (summary.value.projects_without_scope) {
    out.push({
      key: 'no-scope',
      label: '实战项目未配授权范围',
      count: summary.value.projects_without_scope,
      tone: 'danger',
      to: '/v2/projects',
    })
  }
  if (summary.value.boundary_violations_30d) {
    out.push({
      key: 'violation',
      label: '近 30 天越界拦截',
      count: summary.value.boundary_violations_30d,
      tone: 'danger',
      to: '/v2/scanning',
    })
  }
  return out
})

/* ── 2 今日待办 ───────────────────────────────────────────
   每一项都对应一个能直接开工的队列，点了就进去。 */
const todos = computed(() => {
  const by = findingStats.value.by_status || {}
  const failedScans = scans.value.filter((s) => s.status === 'failed' || s.status === 'stopped').length
  return [
    {
      key: 'retest',
      label: '待复测',
      value: (by.retest_pending || 0) + (by.reopen || 0),
      tone: 'warning',
      hint: '客户说修完了，逐条验证',
      to: '/v2/vulns',
    },
    {
      key: 'unverified',
      label: '未验证线索',
      value: findingStats.value.unverified || 0,
      tone: 'danger',
      hint: '扫出来了，还没确认能不能打',
      to: '/v2/vulns',
    },
    {
      key: 'report',
      label: '待出报告',
      value: reports.value.projects_without_report || 0,
      tone: 'accent',
      hint: '有项目还没生成过报告',
      to: '/v2/projects',
    },
    {
      key: 'scan-failed',
      label: '扫描失败',
      value: failedScans,
      tone: 'danger',
      hint: '最近 50 轮里失败或中止',
      to: '/v2/scanning',
    },
  ]
})

/* ── 3 项目交付看板 ───────────────────────────────────────
   阶段顺序按「离交付还有多远」排：出过报告就算交付完，
   有待复测就是复测中——扫描中排在这些之前，因为它是正在进行的事实。 */
const scanningProjectIds = computed(
  () => new Set(scans.value.filter((s) => s.status === 'running' || s.status === 'pending').map((s) => s.project_id)),
)

function stageOf(p) {
  if (scanningProjectIds.value.has(p.id)) return { key: 'scanning', label: '扫描中' }
  if (p.has_report) return { key: 'delivered', label: '已出报告' }
  if ((p.retest_pending || 0) > 0) return { key: 'retest', label: '复测中' }
  if ((p.finding_count || 0) > 0) return { key: 'verify', label: '验证中' }
  if ((p.asset_count || 0) > 0) return { key: 'recon', label: '测绘中' }
  return { key: 'new', label: '未开工' }
}

const projects = computed(() => {
  // summary 的 recent_projects 带每项目统计；/projects 带全量授权信息。
  // 以 summary 为准（它有 retest / has_report），按最近活动排。
  return [...(summary.value.recent_projects || [])].sort(
    (a, b) => new Date(b.last_activity || 0) - new Date(a.last_activity || 0),
  )
})

function daysLeft(date) {
  if (!date) return null
  const t = new Date(`${date}T23:59:59`).getTime()
  return Math.ceil((t - Date.now()) / 86400000)
}

function authText(p) {
  const d = daysLeft(p.auth_end_date)
  if (d === null) return '未填授权期'
  if (d < 0) return `已过期 ${-d} 天`
  if (d === 0) return '今天到期'
  return `剩 ${d} 天`
}

function authTone(p) {
  const d = daysLeft(p.auth_end_date)
  if (d === null) return 'skipped'
  if (d < 0) return 'failed'
  if (d <= 7) return 'pending'
  return 'done'
}

function shortTime(iso) {
  if (!iso) return '—'
  const s = String(iso).replace('T', ' ')
  return s.slice(5, 16)
}

/* ── 4 趋势与能力 ─────────────────────────────────────── */
const engines = computed(() => ({ enabled: plugins.value.enabled || 0, total: plugins.value.total || 0 }))
const queue = computed(() => ({ running: scans.value.filter((s) => s.status === 'running' || s.status === 'pending').length }))
const lastFailure = computed(() => scans.value.find((s) => s.status === 'failed' && s.fail_reason) || null)

const trendState = computed(() => {
  if (loading.value) return 'loading'
  if (loadError.value) return 'error'
  return (trend.value.new || []).some((v) => v > 0) ? 'ready' : 'empty'
})

const loadTrend = async () => {
  trendLoading.value = true
  try {
    const r = await api.get('/dashboard/trend', { params: { days: trendDays.value } })
    trend.value = { labels: r.labels || [], new: r.new || [], retested: r.retested || [] }
  } catch {
    trend.value = { labels: [], new: [], retested: [] }
  } finally {
    trendLoading.value = false
  }
}

const setTrendDays = (d) => {
  trendDays.value = d
  loadTrend()
}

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
  const tasks = [
    api.get('/dashboard/summary').then((r) => { summary.value = r }).catch((e) => {
      loadError.value = e.response?.data?.detail || e.friendlyMessage || '仪表盘摘要请求失败'
    }),
    api.get('/projects').then((r) => { allProjects.value = r.items || [] }).catch(() => {}),
    api.get('/global/findings').then((r) => { findingStats.value = r.stats || {} }).catch(() => {}),
    api.get('/global/reports').then((r) => { reports.value = r }).catch(() => {}),
    api.get('/global/scans').then((r) => { scans.value = r.items || [] }).catch(() => {}),
    api.get('/plugins').then((r) => {
      const items = r.items || []
      plugins.value = { enabled: items.filter((i) => i.is_enabled !== false).length, total: items.length }
    }).catch(() => {}),
    api.get('/health').then((r) => { health.value = r }).catch(() => {}),
  ]
  await Promise.all(tasks)
  await loadTrend()
  loading.value = false
  lastSync.value = new Date().toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
}

onMounted(loadAll)
</script>

<style scoped>
/* 超宽屏：内容区封顶，否则一张趋势图会被拉到 2000px 宽，只是更扁没有更多信息 */
.dash {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-16);
  width: 100%;
  max-width: 1680px;
}

/* ── 1 合规红线 ── */
.dash-strip {
  display: flex;
  align-items: center;
  gap: var(--rs-space-12);
  flex-wrap: wrap;
  padding: var(--rs-space-8) var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.dash-strip__eyebrow {
  font-size: var(--rs-fs-label);
  font-weight: 600;
  letter-spacing: 0.06em;
  color: var(--rs-text-tertiary);
  white-space: nowrap;
}

.dash-strip__body {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  flex-wrap: wrap;
  min-width: 0;
}

.dash-strip__calm { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.dash-alert {
  display: inline-flex;
  align-items: baseline;
  gap: var(--rs-space-6);
  padding: var(--rs-space-4) var(--rs-space-12);
  border-radius: var(--rs-r-pill);
  border: 1px solid var(--rs-border-subtle);
  background: var(--rs-bg-card);
  font-family: inherit;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-alert:hover { border-color: var(--rs-accent); }
.dash-alert.is-danger { background: var(--rs-danger-dim); border-color: var(--rs-danger); color: var(--rs-danger); }
.dash-alert.is-warning { background: var(--rs-warning-dim); border-color: var(--rs-warning); color: var(--rs-warning); }

.dash-alert__n {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-weight: 700;
}

/* ── 2 今日待办 ── */
.dash-todos {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--rs-space-12);
}

.dash-todo {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  padding: var(--rs-space-12);
  text-align: left;
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  cursor: pointer;
  font-family: inherit;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-todo:hover { border-color: var(--rs-accent); }
.dash-todo:focus-visible { outline: none; border-color: var(--rs-border-focus); box-shadow: var(--rs-shadow-glow); }

.dash-todo__label { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.dash-todo__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric-lg);
  font-weight: 700;
  line-height: 1.05;
  color: var(--rs-text-primary);
}

.dash-todo__value.is-warning { color: var(--rs-warning); }
.dash-todo__value.is-danger { color: var(--rs-danger); }
.dash-todo__value.is-accent { color: var(--rs-accent); }

.dash-todo__hint {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* ── 3 项目交付看板 ── */
.dash-board {
  display: flex;
  flex-direction: column;
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  overflow: hidden;
}

.dash-board__head {
  display: flex;
  align-items: baseline;
  gap: var(--rs-space-8);
  padding: var(--rs-space-12) var(--rs-space-16);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.dash-board__title { margin: 0; font-size: var(--rs-fs-h3); font-weight: 600; }
.dash-board__sub { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

/* 一行一项目：列宽固定，保证每一行的「资产/漏洞/待复测」严格成列 */
.dash-board__row {
  display: grid;
  grid-template-columns: minmax(220px, 2.2fr) 64px 116px 84px 56px 56px 64px 96px;
  align-items: center;
  gap: var(--rs-space-12);
  width: 100%;
  padding: var(--rs-space-8) var(--rs-space-16);
  background: none;
  border: 0;
  border-bottom: 1px solid var(--rs-border-subtle);
  font-family: inherit;
  font-size: var(--rs-fs-body);
  text-align: left;
  color: var(--rs-text-primary);
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-board__row:last-child { border-bottom: 0; }
.dash-board__row:hover { background: var(--rs-bg-hover); }

.dash-board__row--head {
  cursor: default;
  padding-top: var(--rs-space-6);
  padding-bottom: var(--rs-space-6);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
  background: var(--rs-bg-panel);
}

.dash-board__row--head:hover { background: var(--rs-bg-panel); }

.dash-board__name { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.dash-board__row .is-num { text-align: right; }

.dash-stage {
  display: inline-flex;
  align-items: center;
  padding: 1px var(--rs-space-8);
  border-radius: var(--rs-r-pill);
  font-size: var(--rs-fs-label);
  border: 1px solid var(--rs-border-subtle);
  color: var(--rs-text-secondary);
}

.dash-stage.is-scanning { color: var(--rs-warning); border-color: var(--rs-warning); }
.dash-stage.is-retest { color: var(--rs-accent); border-color: var(--rs-accent); }
.dash-stage.is-delivered { color: var(--rs-success); border-color: var(--rs-success); }
.dash-stage.is-new { color: var(--rs-text-placeholder); }

/* ── 4 底部两栏：等高、底边对齐 ── */
.dash-bottom {
  display: grid;
  grid-template-columns: minmax(0, 1.7fr) minmax(300px, 1fr);
  gap: var(--rs-space-12);
  align-items: stretch;
}

.dash-panel {
  display: flex;
  flex-direction: column;
  min-width: 0;
  padding: var(--rs-space-16);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.dash-panel__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-12);
}

.dash-panel__title { margin: 0; font-size: var(--rs-fs-body); font-weight: 600; }
.dash-panel__sub { margin-top: 2px; font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); }

.dash-range {
  display: inline-flex;
  gap: 2px;
  padding: 2px;
  flex: none;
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
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in), color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-range__btn:hover { color: var(--rs-text-secondary); }
.dash-range__btn.is-on { background: var(--rs-bg-elevated); color: var(--rs-text-primary); font-weight: 600; }
.dash-range__btn:focus-visible { outline: none; box-shadow: var(--rs-shadow-glow); }

.dash-cap {
  display: flex;
  flex-direction: column;
  flex: 1;
}

.dash-cap__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
  padding: var(--rs-space-8) 0;
  border-bottom: 1px solid var(--rs-border-subtle);
}

.dash-cap__name { font-size: var(--rs-fs-body); color: var(--rs-text-secondary); }
.dash-cap__value { font-family: var(--rs-font-mono); font-variant-numeric: tabular-nums; }

.dash-cap__fail {
  margin-top: var(--rs-space-12);
  padding-top: var(--rs-space-8);
  border-top: 1px solid var(--rs-border-subtle);
  font-size: var(--rs-fs-meta);
}

.dash-cap__why {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  margin: var(--rs-space-4) 0 0;
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-secondary);
}

.dash-cap__ok {
  margin: var(--rs-space-12) 0 0;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

@media (max-width: 1280px) {
  .dash-todos { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .dash-bottom { grid-template-columns: minmax(0, 1fr); }
}

@media (prefers-reduced-motion: reduce) {
  .dash-alert, .dash-todo, .dash-board__row, .dash-range__btn { transition: none; }
}
</style>