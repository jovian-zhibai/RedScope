<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <el-button text size="small" @click="$router.push(p(`/projects/${pid}`))">← 项目</el-button>
        <h2 class="rs-page-head__title">扫描任务</h2>
        <p class="rs-page-head__desc">
          单次扫描通常 2–5 分钟。运行中的任务每 5 秒刷新一次进度，可以离开本页，完成后会弹提示。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="load" :loading="refreshing">刷新</el-button>
        <el-button type="primary" @click="showCreate = true">新建扫描</el-button>
      </div>
    </div>

    <div class="rs-mini-strip">
      <div class="rs-mini">
        <span class="rs-mini__label">总任务</span>
        <span class="rs-mini__value">{{ tasks.length }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">运行中</span>
        <span class="rs-mini__value rs-mini__value--warning">{{ runningCount }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">已完成</span>
        <span class="rs-mini__value rs-mini__value--success">{{ completedCount }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">累计发现漏洞</span>
        <span class="rs-mini__value rs-mini__value--danger">{{ totalVulns }}</span>
      </div>
    </div>

    <el-table v-loading="loading" :data="tasks" style="width: 100%;" @row-click="openDetail">
      <template #empty>
        <div v-if="loading" style="height: 160px" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          title="还没有扫描任务"
          description="选好目标、策略和引擎就能起一轮。标准策略跑 nmap + nuclei，深度策略会加 httpx 和目录爆破，耗时更久。"
          action-text="新建扫描"
          inline
          bare
          @retry="load"
          @action="showCreate = true"
        />
      </template>

      <el-table-column label="任务" min-width="220">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.task_name }}</span>
            <span class="rs-cell-sub rs-mono">{{ row.created_at?.split('T')[0] }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="策略" width="90">
        <template #default="{ row }">
          <span class="rs-sev" :class="row.scan_strategy === 'deep' ? 'critical' : row.scan_strategy === 'standard' ? 'medium' : 'low'">
            {{ strategyLabel[row.scan_strategy] || row.scan_strategy }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="引擎" width="170">
        <template #default="{ row }">
          <div class="rs-engine-tags">
            <span v-for="e in (row.engines || [])" :key="e" class="rs-engine-tag">{{ e }}</span>
            <span v-if="!row.engines?.length" class="rs-cell-sub">按策略自动</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="状态" width="120">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-status" :class="statusClass[row.status] || 'skipped'">
              {{ statusLabel[row.status] || row.status }}
            </span>
            <span v-if="row.status === 'failed'" class="rs-cell-sub">点击看原因</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="进度" width="170">
        <template #default="{ row }">
          <div class="rs-progress-cell">
            <span class="rs-bar">
              <span
                class="rs-bar__fill"
                :class="row.status === 'failed' ? 'danger' : row.status === 'completed' ? 'success' : 'warning'"
                :style="{ width: (row.progress || 0) + '%' }"
              />
            </span>
            <span class="rs-cell-sub rs-mono">
              {{ row.progress || 0 }}% · {{ row.scanned_count || 0 }}/{{ row.total_targets || 0 }}
            </span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="漏洞" width="80" align="right">
        <template #default="{ row }">
          <span class="rs-num" :style="row.vulns_found ? 'color: var(--rs-danger); font-weight: 600' : 'color: var(--rs-text-placeholder)'">
            {{ row.vulns_found || 0 }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="操作" width="90" fixed="right">
        <template #default="{ row }">
          <el-button v-if="row.status === 'running'" size="small" text type="danger" @click.stop="stopScan(row.id)">停止</el-button>
          <span v-else class="rs-cell-sub">—</span>
        </template>
      </el-table-column>
    </el-table>

    <el-drawer v-model="showDetail" :title="detailScan?.task_name || '扫描详情'" size="620px">
      <div v-if="detailScan" class="rs-drawer">
        <!-- 长操作：阶段 + 已用 + 预估，不再是纯转圈 -->
        <RsProgress
          v-if="detailScan.status === 'running'"
          :phase="scanPhase(detailScan)"
          :percent="detailScan.progress || 0"
          :eta-seconds="240"
          :started-at="scanStartedAt(detailScan)"
          :note="`已扫描 ${detailScan.scanned_count || 0} / ${detailScan.total_targets || 0} 个目标。单次扫描一般 2–5 分钟，可以离开这一页。`"
          style="margin-bottom: 16px;"
        />

        <div class="rs-fact-grid">
          <div class="rs-fact">
            <span class="rs-fact__label">状态</span>
            <span class="rs-status" :class="statusClass[detailScan.status] || 'skipped'">
              {{ statusLabel[detailScan.status] || detailScan.status }}
            </span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">进度</span>
            <span class="rs-fact__value rs-mono">{{ detailScan.scanned_count || 0 }} / {{ detailScan.total_targets || 0 }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">发现漏洞</span>
            <span class="rs-fact__value rs-num" :style="detailScan.vulns_found ? 'color: var(--rs-danger)' : ''">{{ detailScan.vulns_found || 0 }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">耗时</span>
            <span class="rs-fact__value rs-mono">{{ durationText(detailScan) }}</span>
          </div>
        </div>

        <div class="rs-section" style="margin-top: 20px;">
          <h3 class="rs-section__title">扫描引擎</h3>
        </div>
        <div class="rs-engine-tags">
          <span v-for="e in (detailScan.engines || [])" :key="e" class="rs-engine-tag">{{ e }}</span>
          <span v-if="!detailScan.engines?.length" class="rs-cell-sub">按策略自动</span>
        </div>

        <div class="rs-section" style="margin-top: 20px;">
          <h3 class="rs-section__title">扫描目标</h3>
          <span class="rs-section__hint">{{ (detailScan.target_assets || []).length }} 个</span>
        </div>
        <pre v-if="detailScan.target_assets?.length" class="rs-code">{{ detailScan.target_assets.join('\n') }}</pre>
        <p v-else class="rs-cell-sub">无目标</p>

        <div class="rs-section" style="margin-top: 20px;">
          <h3 class="rs-section__title">时间</h3>
        </div>
        <div class="rs-time-rows">
          <div><span class="rs-cell-sub">开始</span><span class="rs-mono">{{ detailScan.started_at?.replace('T', ' ').slice(0, 19) || '未开始' }}</span></div>
          <div><span class="rs-cell-sub">结束</span><span class="rs-mono">{{ detailScan.finished_at?.replace('T', ' ').slice(0, 19) || '进行中' }}</span></div>
        </div>

        <template v-if="detailScan.engine_runs?.length">
          <div class="rs-section" style="margin-top: 20px;">
            <h3 class="rs-section__title">引擎执行详情</h3>
          </div>
          <div class="rs-runs">
            <div
              v-for="r in detailScan.engine_runs"
              :key="r.id"
              class="rs-run"
              :class="r.status === 'completed' ? 'is-ok' : r.status === 'failed' ? 'is-bad' : 'is-run'"
            >
              <div class="rs-run__head">
                <strong>{{ r.engine_name }}</strong>
                <span class="rs-status" :class="r.status === 'completed' ? 'done' : r.status === 'failed' ? 'failed' : 'running'">
                  {{ { completed: '完成', failed: '失败', running: '运行中' }[r.status] || r.status }}
                </span>
              </div>
              <div v-if="r.vulns_found" class="rs-run__vulns">发现 {{ r.vulns_found }} 个漏洞</div>
              <pre v-if="r.error_message" class="rs-run__err">{{ r.error_message }}</pre>
              <el-button v-if="r.runner_job_id" size="small" text @click="loadLogs(r.runner_job_id)">查看日志</el-button>
            </div>
          </div>
        </template>
        <div v-else-if="detailScan.status === 'completed' || detailScan.status === 'failed'" class="rs-hint rs-hint--warning" style="margin-top: 20px;">
          没有引擎执行记录。常见原因：Celery Worker 未启动、插件未加载、scan-runner 服务未运行。
        </div>

        <div v-if="detailScan.vulns_found > 0" style="margin-top: 20px;">
          <el-button type="primary" size="small" @click="$router.push(p(`/projects/${pid}/findings`)); showDetail = false">
            查看发现的漏洞 →
          </el-button>
        </div>
        <div v-else-if="detailScan.status === 'completed'" class="rs-hint rs-hint--warning" style="margin-top: 20px;">
          <strong>扫描完成但没有发现漏洞。</strong>
          可能目标不可达、目标本身没有已知漏洞，或引擎配置有问题 —— 先看下面的引擎执行详情有没有报错。
        </div>

        <div v-if="detailScan.status === 'running'" style="margin-top: 20px;">
          <el-button type="danger" size="small" @click="stopScan(detailScan.id); showDetail = false">停止扫描</el-button>
        </div>

        <template v-if="scanLogs">
          <div class="rs-section" style="margin-top: 20px;">
            <h3 class="rs-section__title">扫描日志</h3>
          </div>
          <pre class="rs-code rs-code--log">{{ scanLogs }}</pre>
        </template>
      </div>
    </el-drawer>

    <el-dialog v-model="showCreate" title="新建扫描任务" width="620px" class="rs-dialog--md">
      <el-form :model="form" label-width="100px">
        <el-form-item label="任务名称">
          <el-input v-model="form.task_name" placeholder="留空自动按时间生成" />
        </el-form-item>
        <el-form-item label="扫描策略">
          <el-radio-group v-model="form.scan_strategy" @change="onStrategyChange">
            <el-radio-button value="quick">快速</el-radio-button>
            <el-radio-button value="standard">标准</el-radio-button>
            <el-radio-button value="deep">深度</el-radio-button>
          </el-radio-group>
          <p class="rs-form-hint">
            {{ strategyHint[form.scan_strategy] }}
          </p>
        </el-form-item>
        <el-form-item label="扫描引擎">
          <el-checkbox-group v-model="form.engines">
            <el-checkbox v-for="eng in availableEngines" :key="eng.name" :value="eng.name">
              {{ eng.display_name }}
              <span class="rs-cell-sub">（{{ eng.category }}）</span>
            </el-checkbox>
          </el-checkbox-group>
          <p class="rs-form-hint">不选则按策略自动匹配</p>
        </el-form-item>
        <el-form-item label="目标">
          <el-input
            v-model="form.targetsText"
            type="textarea"
            :rows="5"
            class="rs-textarea--code"
            placeholder="每行一个目标（IP / 域名 / URL / CIDR）&#10;192.168.1.0/24&#10;example.com&#10;10.0.0.1"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" @click="createScan" :loading="creating">
          {{ creating ? '正在创建…' : '开始扫描' }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import { logSessionActivity } from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { RsState, RsProgress } from '../components/ui'

const route = useRoute()
const { p } = useVersionPrefix()
const pid = route.params.id
const tasks = ref([])
const showCreate = ref(false)
const creating = ref(false)
const refreshing = ref(false)
const availableEngines = ref([])
const showDetail = ref(false)
const detailScan = ref(null)
const scanLogs = ref('')
const form = ref({ task_name: '', scan_strategy: 'standard', engines: ['nmap', 'nuclei'], targetsText: '' })

const loading = ref(true)
const loadError = ref('')

const strategyLabel = { quick: '快速', standard: '标准', deep: '深度' }
const statusLabel = { pending: '排队中', running: '扫描中', completed: '已完成', failed: '失败', stopped: '已停止' }
const statusClass = { pending: 'pending', running: 'running', completed: 'done', failed: 'failed', stopped: 'skipped' }
const strategyHint = {
  quick: 'nmap 端口扫描，最快，适合先摸清开放端口。',
  standard: 'nmap + nuclei，端口加漏洞验证，日常首选。',
  deep: 'nmap + nuclei + httpx + dirsearch，全量扫描，最慢但覆盖面最广。',
}

const runningCount = computed(() => tasks.value.filter((t) => t.status === 'running' || t.status === 'pending').length)
const completedCount = computed(() => tasks.value.filter((t) => t.status === 'completed').length)
const totalVulns = computed(() => tasks.value.reduce((a, t) => a + (t.vulns_found || 0), 0))

/** 阶段名：让用户知道现在跑到哪一步，而不是只看到百分比 */
function scanPhase(scan) {
  const pct = scan.progress || 0
  if (scan.status === 'pending') return '排队等引擎'
  if (pct < 25) return '端口探测'
  if (pct < 70) return '漏洞验证'
  if (pct < 95) return '整理结果'
  return '收尾'
}

function scanStartedAt(scan) {
  const t = scan?.started_at ? new Date(scan.started_at).getTime() : NaN
  return Number.isFinite(t) ? t : Date.now()
}

function durationText(scan) {
  const s = scan?.started_at ? new Date(scan.started_at).getTime() : null
  const e = scan?.finished_at ? new Date(scan.finished_at).getTime() : Date.now()
  if (!s) return '—'
  const sec = Math.max(0, Math.round((e - s) / 1000))
  if (sec < 60) return `${sec} 秒`
  return `${Math.floor(sec / 60)} 分 ${sec % 60} 秒`
}

const strategyEngines = { quick: ['nmap'], standard: ['nmap', 'nuclei'], deep: ['nmap', 'nuclei', 'httpx', 'dirsearch'] }
const onStrategyChange = () => { form.value.engines = [...(strategyEngines[form.value.scan_strategy] || [])] }

let pollTimer = null

const load = async () => {
  refreshing.value = true
  if (!tasks.value.length) loading.value = true
  loadError.value = ''
  try {
    const res = await api.get(`/projects/${pid}/scans`)
    tasks.value = res.items || []
  } catch (e) {
    loadError.value = e.response?.data?.detail || e.friendlyMessage || e.message || '加载扫描任务失败'
  } finally {
    refreshing.value = false
    loading.value = false
  }
}

const loadEngines = async () => {
  try {
    const res = await api.get('/plugins')
    availableEngines.value = (res.items || []).filter((pl) => pl.is_enabled)
  } catch (e) { /* 引擎列表拿不到不影响主流程 */ }
}

const createScan = async () => {
  const targets = form.value.targetsText.split('\n').map(s => s.trim()).filter(Boolean)
  if (!targets.length) { ElMessage.warning('请输入至少一个目标'); return }
  creating.value = true
  try {
    const payload = {
      task_name: form.value.task_name || `${form.value.scan_strategy}扫描 - ${new Date().toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })}`,
      scan_strategy: form.value.scan_strategy,
      targets,
    }
    if (form.value.engines.length) payload.engines = form.value.engines
    const res = await api.post(`/projects/${pid}/scans`, payload)
    showCreate.value = false
    form.value = { task_name: '', scan_strategy: 'standard', engines: [], targetsText: '' }
    const allWarnings = []
    if (res.cloud_warnings?.length) allWarnings.push(...res.cloud_warnings.map(w => `${w.provider}: ${w.notice}`))
    if (res.opsec_warnings?.length) allWarnings.push(...res.opsec_warnings.map(w => `${w.message} → ${w.suggestion}`))
    if (allWarnings.length > 0) {
      ElMessage.warning({ message: `扫描已创建。注意：\n${allWarnings.join('\n')}`, duration: 15000, showClose: true })
    } else {
      ElMessage.success('扫描任务已创建')
    }
    logSessionActivity(pid, '创建扫描', `${payload.scan_strategy} 策略, ${targets.length} 个目标`)
    await load()
  } catch (e) {
    const detail = e.response?.data?.detail
    if (detail?.violations) { ElMessage.error(`目标越界：${detail.violations.map(v => v.target + ' - ' + v.reason).join('; ')}`) }
    else { ElMessage.error(detail?.message || '创建失败') }
  } finally { creating.value = false }
}

const stopScan = async (id) => {
  try {
    await api.post(`/projects/${pid}/scans/${id}/stop`)
    ElMessage.success('已停止')
    await load()
  } catch (e) { ElMessage.error(e.response?.data?.detail || '停止失败') }
}

const openDetail = async (row) => {
  scanLogs.value = ''
  try {
    detailScan.value = await api.get(`/projects/${pid}/scans/${row.id}`)
  } catch {
    detailScan.value = row
  }
  showDetail.value = true
}

const loadLogs = async (jobId) => {
  try {
    const res = await api.get(`/projects/${pid}/scans/${detailScan.value.id}/logs/${jobId}`)
    scanLogs.value = (res.stderr || '') + (res.stdout ? '\n--- stdout ---\n' + res.stdout : '')
  } catch { scanLogs.value = '无法加载日志' }
}

const prevRunning = ref(new Set())

onMounted(async () => {
  await Promise.all([load(), loadEngines()])
  prevRunning.value = new Set(tasks.value.filter(t => t.status === 'running' || t.status === 'pending').map(t => t.id))
  pollTimer = setInterval(async () => {
    const hadRunning = prevRunning.value.size > 0
    if (hadRunning) {
      await load()
      const nowRunning = new Set(tasks.value.filter(t => t.status === 'running' || t.status === 'pending').map(t => t.id))
      for (const id of prevRunning.value) {
        if (!nowRunning.has(id)) {
          const finished = tasks.value.find(t => t.id === id)
          if (finished) {
            ElMessage.success({ message: `扫描「${finished.task_name}」已完成，发现 ${finished.vulns_found || 0} 个漏洞`, duration: 10000, showClose: true })
            if (Notification.permission === 'granted') {
              new Notification('RedScope 扫描完成', { body: `${finished.task_name}: ${finished.vulns_found || 0} 个漏洞` })
            }
          }
        }
      }
      prevRunning.value = nowRunning
    }
  }, 5000)
  if (Notification.permission === 'default') Notification.requestPermission()
})

onUnmounted(() => { if (pollTimer) clearInterval(pollTimer) })
</script>

<style scoped>
.rs-mini-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--rs-space-12);
  margin-bottom: var(--rs-space-16);
}

.rs-mini {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-12) var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-mini__label { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-mini__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric);
  font-weight: 700;
  line-height: 1.1;
}

.rs-mini__value--warning { color: var(--rs-warning); }
.rs-mini__value--success { color: var(--rs-success); }
.rs-mini__value--danger { color: var(--rs-danger); }

.rs-cell-stack { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.rs-cell-title { font-size: var(--rs-fs-body); font-weight: 500; color: var(--rs-text-primary); }
.rs-cell-sub { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-engine-tags { display: flex; flex-wrap: wrap; gap: var(--rs-space-4); }

.rs-engine-tag {
  padding: 1px var(--rs-space-6);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  background: var(--rs-bg-card);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-secondary);
}

.rs-progress-cell { display: flex; flex-direction: column; gap: var(--rs-space-4); }
.rs-progress-cell .rs-bar { height: 4px; }

.rs-drawer { display: flex; flex-direction: column; }

.rs-fact-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--rs-space-8);
}

.rs-fact {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-8) var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
}

.rs-fact__label { font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); }
.rs-fact__value { font-size: var(--rs-fs-body); color: var(--rs-text-primary); }

.rs-time-rows { display: flex; flex-direction: column; gap: var(--rs-space-4); font-size: var(--rs-fs-body); }
.rs-time-rows > div { display: flex; gap: var(--rs-space-12); }

.rs-runs { display: flex; flex-direction: column; gap: var(--rs-space-8); }

.rs-run {
  padding: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-left-width: 3px;
  border-radius: var(--rs-r-1);
}

.rs-run.is-ok { border-left-color: var(--rs-success); }
.rs-run.is-bad { border-left-color: var(--rs-danger); }
.rs-run.is-run { border-left-color: var(--rs-warning); }

.rs-run__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-8);
  font-size: var(--rs-fs-body);
}

.rs-run__vulns { margin-top: var(--rs-space-4); font-size: var(--rs-fs-meta); color: var(--rs-danger); }

.rs-run__err {
  margin-top: var(--rs-space-4);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
  color: var(--rs-warning);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.rs-hint {
  padding: var(--rs-space-12);
  border-radius: var(--rs-r-1);
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

.rs-hint--warning {
  background: var(--rs-warning-dim);
  border: 1px solid var(--rs-warning-glow);
}

.rs-form-hint {
  margin-top: var(--rs-space-4);
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-tertiary);
}

.rs-code {
  padding: var(--rs-space-12);
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  overflow: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.rs-code--log { max-height: 300px; font-size: var(--rs-fs-label); }

@media (max-width: 1280px) {
  .rs-mini-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .rs-fact-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>