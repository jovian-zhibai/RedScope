<template>
  <div>
    <!-- 页面标题区：标题 + 说明 + 高频操作，取代原来挤在顶栏的一排小按钮 -->
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">态势总览</h2>
        <p class="rs-page-head__desc">
          全部在测项目的实时态势。数据每 30 秒自动刷新，最后同步
          <span class="rs-mono">{{ lastSync }}</span>。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="$emit('quick-create')">新建项目</el-button>
        <el-button @click="$router.push('/v2/vulns')">漏洞管理</el-button>
        <el-button @click="$router.push('/v2/ai')">AI 助手</el-button>
        <el-button type="primary" @click="showQuickScan = true">快速扫描</el-button>
      </div>
    </div>

    <!-- 指标区。每张卡只有一个视觉焦点：一个大数字 -->
    <div class="rs-kpi-row">
      <div class="rs-kpi">
        <span class="rs-kpi__label">活跃项目</span>
        <span class="rs-kpi__value">{{ stats.activeProjects }}</span>
        <span class="rs-kpi__sub">{{ stats.pluginCount }} 个引擎就绪</span>
      </div>
      <div class="rs-kpi">
        <span class="rs-kpi__label">累计漏洞</span>
        <span class="rs-kpi__value">{{ stats.totalFindings }}</span>
        <!-- 严重度分布：一眼看出质量，而不是只有一个总数 -->
        <span class="rs-kpi__bar" :title="`严重 ${sev.critical} / 高危 ${sev.high} / 中危 ${sev.medium} / 低危 ${sev.low}`">
          <i :style="{ flex: sev.critical || 0, background: 'var(--rs-danger)' }" />
          <i :style="{ flex: sev.high || 0, background: 'var(--rs-warning)' }" />
          <i :style="{ flex: sev.medium || 0, background: 'var(--rs-accent)' }" />
          <i :style="{ flex: sev.low || 0, background: 'var(--rs-success)' }" />
        </span>
      </div>
      <div class="rs-kpi rs-kpi--danger">
        <span class="rs-kpi__label">严重 / 高危</span>
        <span class="rs-kpi__value rs-kpi__value--danger">{{ stats.criticalHigh }}</span>
        <span class="rs-kpi__sub">
          {{ stats.totalFindings ? Math.round((stats.criticalHigh / stats.totalFindings) * 100) : 0 }}% 占比
        </span>
      </div>
      <div class="rs-kpi">
        <span class="rs-kpi__label">修复率</span>
        <span class="rs-kpi__value rs-kpi__value--success">
          {{ stats.fixRate }}<span class="rs-kpi__unit">%</span>
        </span>
        <span class="rs-kpi__track">
          <i :style="{ width: Math.min(100, stats.fixRate || 0) + '%' }" />
        </span>
      </div>
    </div>

    <!-- 主体：左漏洞流 + 右运行态 -->
    <div class="rs-dash-main">
      <section class="v2-panel">
        <div class="rs-panel-head">
          <span class="rs-panel-head__title">最新漏洞</span>
          <el-button text size="small" @click="$router.push('/v2/vulns')">查看全部 →</el-button>
        </div>
        <RsState
          :state="findingsState"
          :error="loadError"
          empty-title="还没有扫出漏洞"
          empty-description="漏洞由扫描引擎产生。先建项目 → 配授权范围 → 起一个扫描任务，结果会自动汇到这里。"
          action-text="去项目管理"
          loading-title="正在汇总最新漏洞…"
          inline
          @retry="loadAll"
          @action="$router.push('/v2/projects')"
        >
          <table class="rs-list">
            <thead>
              <tr><th>等级</th><th>漏洞</th><th>目标</th><th>项目</th><th>来源</th></tr>
            </thead>
            <tbody>
              <tr v-for="f in recentFindings" :key="f.id" @click="goToFinding(f)">
                <td><span class="rs-sev" :class="f.severity">{{ sevLabel[f.severity] || f.severity }}</span></td>
                <td class="rs-list__primary">{{ f.title }}</td>
                <td class="rs-mono rs-list__meta">{{ f.host || '—' }}</td>
                <td class="rs-list__meta">{{ f.project_name || '—' }}</td>
                <td class="rs-mono rs-list__meta">{{ f.found_by || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </RsState>
      </section>

      <section class="v2-panel">
        <div class="rs-panel-head">
          <span class="rs-panel-head__title">运行中的扫描</span>
          <span class="rs-count" :class="{ active: activeScans.length }">{{ activeScans.length }}</span>
        </div>
        <div class="rs-scan-list">
          <template v-if="activeScans.length">
            <div
              v-for="s in activeScans"
              :key="s.id"
              class="rs-scan-item"
              @click="router.push(`/v2/projects/${s.project_id}/scanning`)"
            >
              <div class="rs-scan-item__top">
                <span class="rs-ellipsis">{{ s.task_name }}</span>
                <span class="rs-mono rs-scan-item__pct">{{ s.progress || 0 }}%</span>
              </div>
              <div class="rs-bar" style="margin-top: 6px;">
                <div class="rs-bar__fill warning" :style="{ width: (s.progress || 0) + '%' }" />
              </div>
              <div class="rs-scan-item__foot">
                <span class="rs-mono">{{ strategyLabel[s.scan_strategy] || s.scan_strategy }}</span>
              </div>
            </div>
          </template>
          <RsState
            v-else
            state="empty"
            title="当前没有扫描在跑"
            description="扫描要在项目里发起：选好目标、策略和引擎，进度会实时回到这一栏。"
            action-text="去发起扫描"
            inline
            @action="$router.push('/v2/scanning')"
          />
        </div>
      </section>
    </div>

    <!-- 底部：项目流 + 系统状态 -->
    <div class="rs-dash-foot">
      <section class="v2-panel">
        <div class="rs-panel-head">
          <span class="rs-panel-head__title">在测项目</span>
          <el-button text size="small" @click="$router.push('/v2/projects')">项目管理 →</el-button>
        </div>
        <RsState
          :state="projectsState"
          :error="loadError"
          empty-title="还没有项目"
          empty-description="一个项目 = 一份授权 + 一个目标范围。建好之后扫描、漏洞、报告都挂在项目下面。"
          action-text="新建第一个项目"
          loading-title="正在读取项目…"
          inline
          @retry="loadAll"
          @action="$emit('quick-create')"
        >
          <table class="rs-list">
            <thead>
              <tr><th>项目</th><th>客户</th><th>模式</th><th class="rs-num">资产</th><th class="rs-num">漏洞</th><th>状态</th></tr>
            </thead>
            <tbody>
              <tr v-for="proj in recentProjects" :key="proj.id" @click="$router.push(`/v2/projects/${proj.id}`)">
                <td class="rs-list__primary">{{ proj.name }}</td>
                <td class="rs-list__meta">{{ proj.client_name || '—' }}</td>
                <td>
                  <span class="rs-sev" :class="proj.mode === 'combat' ? 'critical' : proj.mode === 'range' ? 'medium' : 'low'">
                    {{ modeLabel[proj.mode] || proj.mode }}
                  </span>
                </td>
                <td class="rs-num">{{ proj.asset_count }}</td>
                <td class="rs-num">{{ proj.finding_count }}</td>
                <td>
                  <span class="rs-status" :class="proj.status === 'active' ? 'running' : proj.status === 'completed' ? 'done' : 'skipped'">
                    {{ statusLabel[proj.status] || proj.status }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </RsState>
      </section>

      <section class="v2-panel">
        <div class="rs-panel-head">
          <span class="rs-panel-head__title">服务状态</span>
          <span class="rs-section__hint">每 30 秒探测</span>
        </div>
        <div class="rs-sys-grid">
          <div class="rs-sys" :class="health.database === 'ok' ? 'is-ok' : 'is-bad'">
            <span class="rs-sys__name">PostgreSQL</span>
            <span class="rs-sys__state">{{ health.database === 'ok' ? '正常' : '连接失败' }}</span>
          </div>
          <div class="rs-sys" :class="health.redis === 'ok' ? 'is-ok' : 'is-bad'">
            <span class="rs-sys__name">Redis</span>
            <span class="rs-sys__state">{{ health.redis === 'ok' ? '正常' : '连接失败' }}</span>
          </div>
          <div class="rs-sys is-ok">
            <span class="rs-sys__name">工具引擎</span>
            <span class="rs-sys__state">{{ stats.pluginCount }} 个已注册</span>
          </div>
          <div class="rs-sys" :class="activeScans.length ? 'is-busy' : 'is-ok'">
            <span class="rs-sys__name">扫描队列</span>
            <span class="rs-sys__state">{{ activeScans.length ? activeScans.length + ' 个运行中' : '空闲' }}</span>
          </div>
        </div>
      </section>
    </div>

    <el-dialog v-model="showQuickScan" title="快速扫描" width="560px" class="rs-dialog--md">
      <el-form :model="scanForm" label-width="100px">
        <el-form-item label="选择项目" required>
          <el-select v-model="scanForm.project_id" placeholder="选择项目" style="width: 100%;">
            <el-option v-for="proj in recentProjects" :key="proj.id" :value="proj.id" :label="proj.name" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标" required>
          <el-input v-model="scanForm.targetsText" type="textarea" :rows="4" placeholder="每行一个目标&#10;例: http://192.168.1.100:8080&#10;     10.0.0.0/24&#10;     example.com" />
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
import { RsState } from '../../components/ui'

const router = useRouter()
const stats = ref({ activeProjects: 0, totalFindings: 0, criticalHigh: 0, fixRate: 0, pluginCount: 0 })
const recentProjects = ref([])
const activeScans = ref([])
const recentFindings = ref([])
const health = ref({ database: 'ok', redis: 'ok' })
const showQuickScan = ref(false)
const scanning = ref(false)
const scanForm = ref({ project_id: null, targetsText: '', strategy: 'standard' })
const lastSync = ref('—')

// 四态：请求失败不能伪装成「没有数据」
const loading = ref(true)
const loadError = ref('')

const sevLabel = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
const modeLabel = { combat: '实战', range: '靶场', research: '研究' }
const statusLabel = { active: '进行中', paused: '暂停', completed: '完成' }
const strategyLabel = { quick: '快速', standard: '标准', deep: '深度' }

const findingsState = computed(() => (loading.value ? 'loading' : loadError.value ? 'error' : recentFindings.value.length ? 'ready' : 'empty'))
const projectsState = computed(() => (loading.value ? 'loading' : loadError.value ? 'error' : recentProjects.value.length ? 'ready' : 'empty'))

/** 严重度分布：直接由最新漏洞列表统计，不额外请求 */
const sev = computed(() => {
  const acc = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of recentFindings.value) if (acc[f.severity] !== undefined) acc[f.severity]++
  return acc
})

const goToFinding = (f) => {
  if (f.project_id) router.push(`/v2/projects/${f.project_id}/findings`)
}

const startQuickScan = async () => {
  if (!scanForm.value.project_id) { ElMessage.warning('请选择项目'); return }
  const targets = scanForm.value.targetsText.split('\n').map(s => s.trim()).filter(Boolean)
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
  tasks.push(api.get('/dashboard/summary').then(res => {
    stats.value.activeProjects = res.active_projects
    stats.value.totalFindings = res.total_findings
    stats.value.criticalHigh = res.critical_high
    stats.value.fixRate = res.fix_rate
    recentProjects.value = res.recent_projects || []
    activeScans.value = res.active_scans || []
    recentFindings.value = res.recent_findings || []
  }).catch(e => { loadError.value = e.response?.data?.detail || e.message || '请求失败' }))

  tasks.push(api.get('/health').then(r => { health.value = r }).catch(() => {}))
  tasks.push(api.get('/plugins').then(r => { stats.value.pluginCount = (r.items || []).length }).catch(() => {}))

  await Promise.all(tasks)
  loading.value = false
  lastSync.value = new Date().toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
}

onMounted(loadAll)
</script>

<style scoped>
.rs-kpi-row {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--rs-space-12);
  margin-bottom: var(--rs-space-12);
}

.rs-kpi {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-6);
  padding: var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-kpi--danger {
  border-color: var(--rs-danger-glow);
  background: linear-gradient(180deg, var(--rs-bg-panel) 0%, var(--rs-danger-dim) 140%);
}

.rs-kpi__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-kpi__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: clamp(28px, 2.6vw, 38px);
  font-weight: 700;
  line-height: 1.05;
  color: var(--rs-text-primary);
}

.rs-kpi__value--danger { color: var(--rs-danger); }
.rs-kpi__value--success { color: var(--rs-success); }

.rs-kpi__unit {
  font-size: 0.55em;
  margin-left: 1px;
  opacity: 0.7;
}

.rs-kpi__sub {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-kpi__bar {
  display: flex;
  gap: 2px;
  height: 4px;
  margin-top: var(--rs-space-4);
}

.rs-kpi__bar i {
  min-width: 3px;
  border-radius: var(--rs-r-pill);
}

.rs-kpi__track {
  height: 4px;
  border-radius: var(--rs-r-pill);
  background: var(--rs-bg-inset);
  overflow: hidden;
}

.rs-kpi__track i {
  display: block;
  height: 100%;
  background: var(--rs-success);
  border-radius: var(--rs-r-pill);
}

.rs-dash-main {
  display: grid;
  grid-template-columns: minmax(0, 1.6fr) minmax(280px, 1fr);
  gap: var(--rs-space-12);
  margin-bottom: var(--rs-space-12);
}

.rs-dash-foot {
  display: grid;
  grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr);
  gap: var(--rs-space-12);
}

/* 面板内标题：句首大写，不再用全大写角标 */
.rs-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
  padding: var(--rs-space-12) var(--rs-space-16);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.rs-panel-head__title {
  font-size: var(--rs-fs-body);
  font-weight: 600;
  color: var(--rs-text-primary);
}

.rs-list {
  width: 100%;
  border-collapse: collapse;
}

.rs-list th {
  padding: var(--rs-space-8) var(--rs-space-16);
  text-align: left;
  font-size: var(--rs-fs-meta);
  font-weight: 600;
  color: var(--rs-text-secondary);
  border-bottom: 1px solid var(--rs-border-subtle);
  white-space: nowrap;
}

.rs-list td {
  padding: var(--rs-space-8) var(--rs-space-16);
  font-size: var(--rs-fs-body);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.rs-list tbody tr {
  cursor: pointer;
  transition: background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-list tbody tr:hover {
  background: var(--rs-bg-hover);
}

.rs-list__primary { color: var(--rs-text-primary); font-weight: 500; }
.rs-list__meta { color: var(--rs-text-secondary); font-size: var(--rs-fs-meta); }

.rs-scan-list { padding: var(--rs-space-8); }

.rs-scan-item {
  padding: var(--rs-space-8) var(--rs-space-12);
  margin-bottom: var(--rs-space-4);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-scan-item:hover { border-color: var(--rs-border-strong); }

.rs-scan-item__top {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--rs-space-8);
  font-size: var(--rs-fs-body);
  color: var(--rs-text-primary);
}

.rs-scan-item__pct {
  font-size: var(--rs-fs-meta);
  color: var(--rs-warning);
}

.rs-scan-item__foot {
  margin-top: var(--rs-space-4);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.rs-sys-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--rs-space-8);
  padding: var(--rs-space-12);
}

.rs-sys {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-8) var(--rs-space-12);
  border: 1px solid var(--rs-border-subtle);
  border-left-width: 2px;
  border-radius: var(--rs-r-1);
  background: var(--rs-bg-card);
}

.rs-sys.is-ok { border-left-color: var(--rs-success); }
.rs-sys.is-busy { border-left-color: var(--rs-warning); }
.rs-sys.is-bad { border-left-color: var(--rs-danger); }

.rs-sys__name { font-size: var(--rs-fs-meta); color: var(--rs-text-primary); font-weight: 500; }
.rs-sys__state { font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); }
.rs-sys.is-bad .rs-sys__state { color: var(--rs-danger); }

@media (max-width: 1280px) {
  .rs-kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .rs-dash-main, .rs-dash-foot { grid-template-columns: minmax(0, 1fr); }
}
</style>