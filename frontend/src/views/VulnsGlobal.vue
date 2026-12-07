<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">漏洞管理</h2>
        <p class="rs-page-head__desc">
          跨项目的漏洞总视图，只读。点任意一行进入所属项目的漏洞列表 —— 复测、误报标记、修复状态流转都在那里做。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="$router.push('/v2/projects')">项目管理</el-button>
      </div>
    </div>

    <!-- 统计条：先告诉用户「总量和分布」，再让他筛选。点击即筛。 -->
    <div class="rs-statbar">
      <button
        v-for="c in chips"
        :key="c.key"
        type="button"
        class="rs-chip"
        :class="[`is-${c.tone}`, { 'is-on': activeChip === c.key }]"
        @click="pickChip(c.key)"
      >
        <span class="rs-chip__label">{{ c.label }}</span>
        <span class="rs-chip__value">{{ c.value }}</span>
      </button>
    </div>

    <div class="rs-toolbar">
      <el-select v-model="filterStatus" placeholder="全部状态" clearable class="rs-w-140" @change="load">
        <el-option value="unfixed" label="未修复" /><el-option value="fixing" label="修复中" />
        <el-option value="fixed" label="已修复" />
      </el-select>

      <span class="rs-toolbar__spacer" />

      <!-- 列显隐：宽表在不同屏幕上该能自己取舍 -->
      <el-popover placement="bottom-end" :width="200" trigger="click">
        <template #reference>
          <el-button size="small">列显示</el-button>
        </template>
        <div class="rs-colpick">
          <el-checkbox v-for="c in allColumns" :key="c.key" :model-value="!hidden[c.key]" @change="toggleColumn(c.key)">
            {{ c.label }}
          </el-checkbox>
        </div>
      </el-popover>

      <span class="rs-toolbar__hint">共 {{ findings.length }} 条</span>
    </div>

    <el-table
      v-loading="loading"
      :data="findings"
      class="rs-w-full"
      :row-class-name="rowClass"
      @row-click="goToFinding"
    >
      <template #empty>
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="filterSev || filterStatus ? '当前筛选下没有漏洞' : '还没有漏洞记录'"
          :description="
            filterSev || filterStatus
              ? '换个等级或状态试试；也可能是这些项目的漏洞还没扫出来。'
              : '漏洞由扫描引擎产生：先建项目、配授权范围，再起一轮扫描。'
          "
          :action-text="filterSev || filterStatus ? '清空筛选' : '去项目管理'"
          inline
          bare
          @retry="load"
          @action="filterSev || filterStatus ? clearFilter() : $router.push('/v2/projects')"
        />
      </template>

      <el-table-column v-if="!hidden.severity" label="等级" :width="isCompact ? 84 : 90">
        <template #default="{ row }"><span class="rs-sev" :class="row.severity">{{ sevLabel[row.severity] || row.severity }}</span></template>
      </el-table-column>

      <el-table-column label="漏洞" :min-width="isCompact ? 150 : 280">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.title }}</span>
            <span class="rs-cell-sub">{{ row.vuln_type }} · {{ row.found_by || '未知来源' }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.project && !isCompact" label="项目" width="150">
        <template #default="{ row }"><span class="rs-cell-sub">{{ row.project_name }}</span></template>
      </el-table-column>

      <el-table-column v-if="!hidden.status" label="修复状态" :width="isCompact ? 92 : 110">
        <template #default="{ row }">
          <span class="rs-status" :class="fixClass[row.fix_status] || 'skipped'">
            {{ fixLabel[row.fix_status] || row.fix_status }}
          </span>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.date && !isCompact" label="发现时间" width="120">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ (row.created_at || '').split('T')[0] || '—' }}</span></template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="" width="96" fixed="right">
        <template #default="{ row }">
          <el-button size="small" text type="primary" @click.stop="goToFinding(row)">去处理</el-button>
        </template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import api from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { useCompact } from '../composables/useCompact'
import { RsState } from '../components/ui'

const router = useRouter()
const { p } = useVersionPrefix()
const { isCompact, isNarrow } = useCompact()
const findings = ref([])
const loadError = ref('') // 请求失败的原因。不修这个的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const stats = ref({})
const loading = ref(false)
const filterSev = ref('')
const filterStatus = ref('')
const activeChip = ref('all')

const sevLabel = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
const fixLabel = { unfixed: '未修复', fixing: '修复中', fixed: '已修复', reopen: '复发' }
const fixClass = { unfixed: 'failed', fixing: 'pending', fixed: 'done', reopen: 'failed' }

// 列显隐
const allColumns = [
  { key: 'severity', label: '等级' },
  { key: 'project', label: '项目' },
  { key: 'status', label: '修复状态' },
  { key: 'date', label: '发现时间' },
]
const hidden = ref({})
const toggleColumn = (key) => { hidden.value = { ...hidden.value, [key]: !hidden.value[key] } }

/** 统计条：点击直接把该分类当筛选条件，不用再去下拉里找 */
const chips = computed(() => [
  { key: 'all', label: '全部', value: stats.value.total || 0, tone: 'muted', sev: '', status: '' },
  { key: 'critical', label: '严重', value: stats.value.critical || 0, tone: 'danger', sev: 'critical', status: '' },
  { key: 'high', label: '高危', value: stats.value.high || 0, tone: 'warning', sev: 'high', status: '' },
  { key: 'medium', label: '中危', value: stats.value.medium || 0, tone: 'accent', sev: 'medium', status: '' },
  { key: 'low', label: '低危', value: stats.value.low || 0, tone: 'success', sev: 'low', status: '' },
  { key: 'fixed', label: '已修复', value: stats.value.fixed || 0, tone: 'success', sev: '', status: 'fixed' },
])

const pickChip = (key) => {
  if (activeChip.value === key) { clearFilter(); return }
  const c = chips.value.find((x) => x.key === key)
  activeChip.value = key
  filterSev.value = c?.sev || ''
  filterStatus.value = c?.status || ''
  load()
}

const clearFilter = () => {
  activeChip.value = 'all'
  filterSev.value = ''
  filterStatus.value = ''
  load()
}

/** 行左侧的严重度色条：扫一列颜色就能找到最该看的 */
const rowClass = ({ row }) => `rs-row--${row.severity || 'info'}`

const load = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const params = {}
    if (filterSev.value) params.severity = filterSev.value
    if (filterStatus.value) params.fix_status = filterStatus.value
    const r = await api.get('/global/findings', { params })
    findings.value = r.items || []
    stats.value = r.stats || {}
  } catch (e) {
    findings.value = []
    loadError.value = e?.friendlyMessage || e?.response?.data?.detail || e?.message || '请求失败，请检查后端服务'
  }
  finally { loading.value = false }
}

const goToFinding = (row) => { router.push(p(`/projects/${row.project_id}/findings`)) }

onMounted(load)
</script>

<style scoped>
/* ── 统计条 ── */
.rs-statbar {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-16);
}

.rs-chip {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: var(--rs-space-8) var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
  cursor: pointer;
  font-family: inherit;
  text-align: left;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    transform var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-chip:hover { border-color: var(--rs-border-strong); transform: translateY(-1px); }

.rs-chip.is-on { border-color: var(--rs-accent); background: var(--rs-accent-dim); }

.rs-chip__label {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-chip__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-h2);
  font-weight: 700;
  line-height: 1.1;
  color: var(--rs-text-primary);
}

.rs-chip.is-danger .rs-chip__value { color: var(--rs-danger); }
.rs-chip.is-warning .rs-chip__value { color: var(--rs-warning); }
.rs-chip.is-accent .rs-chip__value { color: var(--rs-accent); }
.rs-chip.is-success .rs-chip__value { color: var(--rs-success); }


/* 行级严重度色条 */
:deep(.el-table__row.rs-row--critical > td.el-table__cell:first-child) {
  box-shadow: inset 2px 0 0 var(--rs-danger);
}
:deep(.el-table__row.rs-row--high > td.el-table__cell:first-child) {
  box-shadow: inset 2px 0 0 var(--rs-warning);
}
:deep(.el-table__row.rs-row--medium > td.el-table__cell:first-child) {
  box-shadow: inset 2px 0 0 var(--rs-accent);
}
:deep(.el-table__row.rs-row--low > td.el-table__cell:first-child) {
  box-shadow: inset 2px 0 0 var(--rs-success);
}

@media (max-width: 1280px) {
  .rs-statbar { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
</style>