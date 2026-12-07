<template>
  <div class="dash">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">态势总览</h2>
        <p class="rs-page-head__desc">
          项目的进度、漏洞的走势、引擎的负载。最后同步
          <span class="rs-mono">{{ lastSync }}</span>。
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

    <!-- 「需要关注」条：3 秒测试真正靠的是异常清单，不是图表。
         只在真有需要处理的事时出现，全是 0 就给一句安心话。 -->
    <div class="dash-attn" :class="{ 'is-calm': !attention.length }">
      <template v-if="attention.length">
        <span class="dash-attn__title">需要关注</span>
        <button
          v-for="a in attention"
          :key="a.key"
          type="button"
          class="dash-attn__item"
          :class="`is-${a.tone}`"
          @click="a.go && $router.push(a.go)"
        >
          <span class="dash-attn__label">{{ a.label }}</span>
          <span class="dash-attn__count">{{ a.count }}</span>
        </button>
      </template>
      <template v-else>
        <span class="dash-attn__title">需要关注</span>
        <span class="dash-attn__calm">当前没有到期授权、没有失败扫描、没有未处理的严重漏洞。</span>
      </template>
    </div>

    <!-- 三栏：左 KPI 竖排（带迷你走势） / 中 趋势与分布 / 右 活动流 -->
    <div class="dash-grid">
      <!-- ── 左：KPI 竖排 ── -->
      <aside class="dash-rail" aria-label="关键指标">
        <div class="dash-rail__head">
          <span class="dash-rail__title">关键指标</span>
          <span class="dash-rail__hint">vs 前 14 天</span>
        </div>

        <article v-for="k in kpis" :key="k.key" class="dash-kpi" :class="`is-${k.tone}`">
          <header class="dash-kpi__head">
            <span class="dash-kpi__label">{{ k.label }}</span>
            <span v-if="k.delta !== null" class="dash-kpi__delta" :class="k.delta >= 0 ? 'is-up' : 'is-down'">
              {{ k.delta >= 0 ? '+' : '' }}{{ k.delta }}%
            </span>
          </header>

          <div class="dash-kpi__value">
            {{ k.value }}<span v-if="k.unit" class="dash-kpi__unit">{{ k.unit }}</span>
          </div>

          <!-- 迷你走势：只表达方向，不标刻度 -->
          <RsTrendChart
            v-if="k.spark && k.spark.length > 1"
            :series="[{ points: k.spark, tone: k.tone }]"
            :height="34"
          />
          <span v-else-if="k.note" class="dash-kpi__note">{{ k.note }}</span>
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

      <!-- ── 中：趋势 + 分布 + 最新漏洞 ── -->
      <main class="dash-main">
        <section class="dash-card">
          <div class="dash-card__head">
            <div>
              <h3 class="dash-card__title">近 14 天新增漏洞</h3>
              <p class="dash-card__sub">按发现日期统计 · 样本 {{ allFindings.length }} 条</p>
            </div>
            <span class="rs-status" :class="trend.delta >= 0 ? 'failed' : 'done'">
              {{ trend.delta >= 0 ? '较前一周 +' + trend.delta + '%' : '较前一周 ' + trend.delta + '%' }}
            </span>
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
              :height="132"
            />
          </RsState>
        </section>

        <section class="dash-card">
          <div class="dash-card__head">
            <h3 class="dash-card__title">严重度分布</h3>
            <span class="dash-card__sub">全部 {{ allFindings.length }} 条</span>
          </div>
          <RsState v-if="!allFindings.length && !loading" state="empty" title="还没有漏洞数据" inline bare />
          <RsDistBar v-else :items="sevItems" />
        </section>

        <section class="dash-card dash-card--grow">
          <div class="dash-card__head">
            <h3 class="dash-card__title">最新漏洞</h3>
            <el-button text size="small" @click="$router.push('/v2/vulns')">全部 →</el-button>
          </div>
          <RsState
            :state="findingsState"
            :error="loadError"
            empty-title="还没有扫出漏洞"
            empty-description="先建项目 → 配授权范围 → 起一轮扫描，结果会自动汇到这里。"
            action-text="去项目管理"
            loading-title="正在读取最新漏洞…"
            inline
            bare
            @retry="loadAll"
            @action="$router.push('/v2/projects')"
          >
            <table class="dash-table">
              <thead>
                <tr><th>等级</th><th>漏洞</th><th>目标</th><th>发现时间</th></tr>
              </thead>
              <tbody>
                <tr v-for="f in recentFindings.slice(0, 8)" :key="f.id" @click="goToFinding(f)">
                  <td><span class="rs-sev" :class="f.severity">{{ sevLabel[f.severity] || f.severity }}</span></td>
                  <td class="dash-table__primary">
                    <span class="rs-ellipsis">{{ f.title }}</span>
                  </td>
                  <td class="rs-mono dash-table__meta">{{ f.host || '—' }}</td>
                  <td class="rs-mono dash-table__meta">{{ dateOf(f) }}</td>
                </tr>
              </tbody>
            </table>
          </RsState>
        </section>
      </main>

      <!-- ── 右：活动流 ── -->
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
            <span class="dash-feed__dot" aria-hidden="true" />
            <div class="dash-feed__body">
              <span class="dash-feed__label">{{ it.label }}</span>
              <span class="dash-feed__text rs-ellipsis">{{ it.text }}</span>
            </div>
            <span class="rs-mono dash-feed__time">{{ it.time }}</span>
          </li>
        </ol>
      </aside>
    </div>

    <el-dialog v-model="showQuickScan" title="快速扫描" width="560px" class="rs-dialog--md">
      <el-form :model="scanForm" label-width="100px">
        <el-form-item label="选择项目" required>
          <el-select v-model="scanForm.project_id" placeholder="选择项目" style="width: 100%;">
            <el-option v-for="proj in recentProjects" :key="proj.id" :value="proj.id" :label="proj.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标" required>
          <el-input v-model="scanForm.targetsText" type="textarea" :rows="4" class="rs-textarea--code" placeholder="每行一个目标&#10;http://192.168.1.100:8080&#10;10.0.0.0/24&#10;example.com" />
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
import { ref, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../../stores/api'
import { RsState, RsTrendChart, RsDistBar } from '../../components/ui'

const router = useRouter()
const stats = ref({ activeProjects: 0, totalFindings: 0, criticalHigh: 0, fixRate: 0, pluginCount: 0 })
const recentProjects = ref([])
const activeScans = ref([])
const recentFindings = ref([])
const allFindings = ref([])
const health = ref({ database: 'ok', redis: 'ok' })
const showQuickScan = ref(false)
const scanning = ref(false)
const scanForm = ref({ project_id: null, targetsText: '', strategy: 'standard' })
const lastSync = ref('—')

const loading = ref(true)
const loadError = ref('')

const sevLabel = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
const DAYS = 14

const findingsState = computed(() => (loading.value ? 'loading' : loadError.value ? 'error' : recentFindings.value.length ? 'ready' : 'empty'))
const trendState = computed(() => {
  if (loading.value) return 'loading'
  if (loadError.value) return 'error'
  return trend.value.series.some((v) => v > 0) ? 'ready' : 'empty'
})

function dateOf(f) {
  const raw = f.created_at || f.found_at || f.discovered_at
  return raw ? String(raw).replace('T', ' ').slice(5, 16) : '—'
}

/** 近 14 天逐日聚合：趋势图和小走势都从这里取，避免两套口径 */
function dailySeries(items, pickValue) {
  const buckets = new Array(DAYS).fill(0)
  const labels = []
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  for (let i = DAYS - 1; i >= 0; i--) {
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
    if (diff >= 0 && diff < DAYS) buckets[DAYS - 1 - diff] += pickValue ? pickValue(it) : 1
  }
  return { series: buckets, labels }
}

const trend = computed(() => {
  const all = dailySeries(allFindings.value)
  const crit = dailySeries(allFindings.value, (f) => (f.severity === 'critical' || f.severity === 'high' ? 1 : 0))
  const last7 = all.series.slice(-7).reduce((a, b) => a + b, 0)
  const prev7 = all.series.slice(0, 7).reduce((a, b) => a + b, 0)
  const delta = prev7 ? Math.round(((last7 - prev7) / prev7) * 100) : last7 > 0 ? 100 : 0
  return { series: all.series, criticalSeries: crit.series, labels: all.labels, delta }
})

const sevItems = computed(() => {
  const acc = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of allFindings.value) if (acc[f.severity] !== undefined) acc[f.severity]++
  return [
    { label: '严重', value: acc.critical, tone: 'danger' },
    { label: '高危', value: acc.high, tone: 'warning' },
    { label: '中危', value: acc.medium, tone: 'accent' },
    { label: '低危', value: acc.low, tone: 'success' },
  ]
})

/** 左侧 KPI 竖排：每个指标一条走势，回答「在变好还是变坏」 */
const kpis = computed(() => {
  const projSeries = dailySeries(recentProjects.value).series
  const critSeries = dailySeries(recentFindings.value, (f) => (f.severity === 'critical' || f.severity === 'high' ? 1 : 0)).series
  return [
    {
      key: 'projects',
      label: '活跃项目',
      value: stats.value.activeProjects,
      tone: 'accent',
      spark: projSeries,
      note: `${recentProjects.value.length} 个项目在册`,
    },
    {
      key: 'findings',
      label: '累计漏洞',
      value: stats.value.totalFindings,
      tone: 'warning',
      spark: trend.value.series,
      note: '按发现日期统计',
    },
    {
      key: 'critical',
      label: '严重 / 高危',
      value: stats.value.criticalHigh,
      tone: 'danger',
      spark: critSeries,
      note: stats.value.totalFindings
        ? `占 ${Math.round((stats.value.criticalHigh / stats.value.totalFindings) * 100)}%`
        : '暂无数据',
    },
    {
      key: 'fix',
      label: '修复率',
      value: stats.value.fixRate,
      unit: '%',
      tone: 'success',
      spark: null,
      note: `${stats.value.totalFindings - stats.value.criticalHigh} 条非高危待处理`,
    },
  ]
})

/**
 * 需要关注：把「应该现在处理」的事挑出来。
 * 这是我对「三秒测试」的答案 —— 图表说明发生了什么，清单说明要做什么。
 */
const attention = computed(() => {
  const now = Date.now()
  const soon = now + 7 * 86400000
  const out = []

  const expired = recentProjects.value.filter((p) => p.auth_end_date && new Date(`${p.auth_end_date}T23:59:59`).getTime() < now)
  if (expired.length) out.push({ key: 'expired', label: '授权已过期', count: expired.length, tone: 'danger', go: '/v2/projects' })

  const expiring = recentProjects.value.filter((p) => {
    if (!p.auth_end_date) return false
    const t = new Date(`${p.auth_end_date}T23:59:59`).getTime()
    return t >= now && t <= soon
  })
  if (expiring.length) out.push({ key: 'expiring', label: '7 天内到期', count: expiring.length, tone: 'warning', go: '/v2/projects' })

  const openCritical = allFindings.value.filter(
    (f) => (f.severity === 'critical' || f.severity === 'high') && f.fix_status !== 'fixed',
  )
  if (openCritical.length) out.push({ key: 'critical', label: '严重/高危未修复', count: openCritical.length, tone: 'danger', go: '/v2/vulns' })

  const pendingRetest = allFindings.value.filter((f) => f.fix_status === 'retest_pending' || f.fix_status === 'reopen')
  if (pendingRetest.length) out.push({ key: 'retest', label: '等待复测', count: pendingRetest.length, tone: 'accent', go: '/v2/vulns' })

  if (activeScans.value.length) out.push({ key: 'running', label: '扫描进行中', count: activeScans.value.length, tone: 'accent', go: '/v2/scanning' })

  return out
})

/** 活动流：把运行中的扫描和最近漏洞合成一条时间线，按时间倒序 */
const feed = computed(() => {
  const items = []
  for (const s of activeScans.value) {
    items.push({
      tone: 'warning',
      label: '扫描中',
      text: `${s.task_name}（${s.progress || 0}%）`,
      time: '现在',
      ts: Date.now(),
      onClick: () => router.push(`/v2/projects/${s.project_id}/scanning`),
    })
  }
  for (const f of recentFindings.value.slice(0, 10)) {
    const raw = f.created_at || f.found_at
    items.push({
      tone: f.severity === 'critical' || f.severity === 'high' ? 'danger' : 'accent',
      label: '新漏洞',
      text: f.title,
      time: raw ? String(raw).replace('T', ' ').slice(5, 16) : '—',
      ts: raw ? new Date(raw).getTime() : 0,
      onClick: () => goToFinding(f),
    })
  }
  return items.sort((a, b) => b.ts - a.ts).slice(0, 12)
})

const goToFinding = (f) => {
  if (f.project_id) router.push(`/v2/projects/${f.project_id}/findings`)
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
  const tasks = []
  tasks.push(api.get('/dashboard/summary').then((res) => {
    stats.value.activeProjects = res.active_projects
    stats.value.totalFindings = res.total_findings
    stats.value.criticalHigh = res.critical_high
    stats.value.fixRate = res.fix_rate
    recentProjects.value = res.recent_projects || []
    activeScans.value = res.active_scans || []
    recentFindings.value = res.recent_findings || []
  }).catch((e) => { loadError.value = e.response?.data?.detail || e.message || '请求失败' }))

  // 趋势和分布需要全量漏洞（summary 只给最近几条）
  tasks.push(api.get('/global/findings').then((r) => { allFindings.value = r.items || [] }).catch(() => {}))
  tasks.push(api.get('/health').then((r) => { health.value = r }).catch(() => {}))
  tasks.push(api.get('/plugins').then((r) => { stats.value.pluginCount = (r.items || []).length }).catch(() => {}))

  await Promise.all(tasks)
  loading.value = false
  lastSync.value = new Date().toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
}

onMounted(loadAll)
</script>

<style scoped>
/* 需要关注条 */
.dash-attn {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  flex-wrap: wrap;
  padding: var(--rs-space-8) var(--rs-space-12);
  margin-bottom: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.dash-attn.is-calm { border-color: var(--rs-border-subtle); }

.dash-attn__title {
  font-size: var(--rs-fs-meta);
  font-weight: 600;
  color: var(--rs-text-secondary);
  margin-right: var(--rs-space-4);
}

.dash-attn__item {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-6);
  padding: var(--rs-space-4) var(--rs-space-12);
  border-radius: var(--rs-r-pill);
  border: 1px solid var(--rs-border-subtle);
  background: var(--rs-bg-panel);
  font-family: inherit;
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-attn__item:hover { border-color: var(--rs-accent); }

.dash-attn__item.is-danger { background: var(--rs-danger-dim); border-color: var(--rs-danger-glow); color: var(--rs-danger); }
.dash-attn__item.is-warning { background: var(--rs-warning-dim); border-color: var(--rs-warning-glow); color: var(--rs-warning); }
.dash-attn__item.is-accent { background: var(--rs-accent-dim); border-color: var(--rs-accent-glow); color: var(--rs-accent); }

.dash-attn__count {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-weight: 700;
}

.dash-attn__calm {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

/* 三栏布局：KPI 竖排轨 + 主区 + 活动流。这是本轮结构改造的重点 ——
   原来「4 张卡横排 + 左表格右空态」一屏只有 4 个数字，看不出趋势。 */
.dash-grid {
  display: grid;
  grid-template-columns: 232px minmax(0, 1fr) 288px;
  gap: var(--rs-space-12);
  align-items: start;
}

.dash-rail {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-8);
  position: sticky;
  top: 0;
}

.dash-rail__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  padding: 0 var(--rs-space-4);
}

.dash-rail__title {
  font-size: var(--rs-fs-meta);
  font-weight: 600;
  color: var(--rs-text-secondary);
}

.dash-rail__hint {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.dash-kpi {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  padding: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  position: relative;
  overflow: hidden;
}

/* 强调靠数字本身，不靠左侧色条 */
.dash-kpi.is-accent { background: linear-gradient(180deg, var(--rs-bg-card) 62%, var(--rs-accent-dim) 100%); }
.dash-kpi.is-warning { background: linear-gradient(180deg, var(--rs-bg-card) 62%, var(--rs-warning-dim) 100%); }
.dash-kpi.is-danger { background: linear-gradient(180deg, var(--rs-bg-card) 62%, var(--rs-danger-dim) 100%); }
.dash-kpi.is-success { background: linear-gradient(180deg, var(--rs-bg-card) 62%, var(--rs-success-dim) 100%); }

.dash-kpi__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--rs-space-4);
}

.dash-kpi__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.dash-kpi__delta {
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
}

.dash-kpi__delta.is-up { color: var(--rs-danger); }
.dash-kpi__delta.is-down { color: var(--rs-success); }

.dash-kpi__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: clamp(24px, 2vw, 30px);
  font-weight: 700;
  line-height: 1.05;
  color: var(--rs-text-primary);
}

.dash-kpi.is-danger .dash-kpi__value { color: var(--rs-danger); }
.dash-kpi.is-success .dash-kpi__value { color: var(--rs-success); }
.dash-kpi.is-warning .dash-kpi__value { color: var(--rs-warning); }
.dash-kpi.is-accent .dash-kpi__value { color: var(--rs-accent); }

.dash-kpi__unit {
  font-size: 0.5em;
  margin-left: 1px;
  opacity: 0.7;
}

.dash-kpi__note {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.dash-sys {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-6);
  padding: var(--rs-space-12);
  margin-top: var(--rs-space-4);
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

.dash-sys__name {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
}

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

.dash-card--grow { flex: 1; }

.dash-card__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-12);
}

.dash-card__title {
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

.dash-table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
}

.dash-table th {
  padding: var(--rs-space-6) var(--rs-space-8);
  text-align: left;
  font-size: var(--rs-fs-label);
  font-weight: 600;
  color: var(--rs-text-tertiary);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.dash-table th:nth-child(1) { width: 74px; }
.dash-table th:nth-child(3) { width: 150px; }
.dash-table th:nth-child(4) { width: 96px; }

.dash-table td {
  padding: var(--rs-space-8);
  font-size: var(--rs-fs-body);
  border-bottom: 1px solid var(--rs-border-subtle);
  overflow: hidden;
}

.dash-table tbody tr {
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-table tbody tr:hover { background: var(--rs-bg-hover); }

.dash-table__primary { color: var(--rs-text-primary); font-weight: 500; }
.dash-table__meta { color: var(--rs-text-secondary); font-size: var(--rs-fs-meta); }

/* 活动流 */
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
  gap: var(--rs-space-2);
  margin: 0;
  padding: 0;
  list-style: none;
  overflow-y: auto;
}

.dash-feed__item {
  display: grid;
  grid-template-columns: 8px minmax(0, 1fr) auto;
  align-items: baseline;
  gap: var(--rs-space-8);
  padding: var(--rs-space-6) var(--rs-space-4);
  border-radius: var(--rs-r-1);
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.dash-feed__item:hover { background: var(--rs-bg-hover); }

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

.dash-feed__label {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.dash-feed__text {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-primary);
}

.dash-feed__time {
  font-size: var(--rs-fs-label);
  color: var(--rs-text-placeholder);
  white-space: nowrap;
}

@media (max-width: 1440px) {
  .dash-grid { grid-template-columns: 200px minmax(0, 1fr) 248px; }
}

@media (max-width: 1180px) {
  .dash-grid { grid-template-columns: minmax(0, 1fr); }
  .dash-rail { position: static; flex-direction: row; flex-wrap: wrap; }
  .dash-kpi { flex: 1 1 180px; }
  .dash-feed { position: static; max-height: none; }
}
</style>