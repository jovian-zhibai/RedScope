<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">扫描任务</h2>
        <p class="rs-page-head__desc">
          全部项目的扫描总视图，只读。扫描在项目里发起，运行中的任务这里能看到实时进度。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="load" :loading="loading">刷新</el-button>
        <el-button type="primary" @click="$router.push('/v2/projects')">去项目管理</el-button>
      </div>
    </div>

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
      <span class="rs-toolbar__hint">运行中的任务每 5 秒刷新一次；完成后会弹提示</span>
      <span class="rs-toolbar__spacer" />
      <el-popover placement="bottom-end" :width="180" trigger="click">
        <template #reference>
          <el-button size="small">列显示</el-button>
        </template>
        <div class="rs-colpick">
          <el-checkbox v-for="c in allColumns" :key="c.key" :model-value="!hidden[c.key]" @change="toggleColumn(c.key)">
            {{ c.label }}
          </el-checkbox>
        </div>
      </el-popover>
      <span class="rs-toolbar__hint">共 {{ tasks.length }} 条</span>
    </div>

    <el-table v-loading="loading" :data="rows" class="rs-w-full" @row-click="goToScan">
      <template #empty>
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          title="还没有扫描任务"
          description="扫描要在项目里发起：先建项目 → 配授权范围 → 选引擎和策略。这里的列表会把所有项目的任务汇总过来。"
          action-text="去项目管理"
          inline
          bare
          @retry="load"
          @action="$router.push('/v2/projects')"
        />
      </template>

      <el-table-column label="任务" :min-width="isCompact ? 160 : 240">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.task_name }}</span>
            <span class="rs-cell-sub">{{ row.project_name }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.strategy && !isCompact" label="策略" width="90">
        <template #default="{ row }">
          <span class="rs-sev" :class="row.scan_strategy === 'deep' ? 'critical' : row.scan_strategy === 'standard' ? 'medium' : 'low'">
            {{ strategyLabel[row.scan_strategy] || row.scan_strategy }}
          </span>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.engines && !isNarrow" label="引擎" width="150">
        <template #default="{ row }">
          <div class="rs-engine-tags">
            <span v-for="e in (row.engines || []).slice(0, 3)" :key="e" class="rs-engine-tag">{{ e }}</span>
            <span v-if="(row.engines || []).length > 3" class="rs-cell-sub">+{{ row.engines.length - 3 }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.status" label="状态" :width="isCompact ? 96 : 132">
        <template #default="{ row }">
          <el-tooltip
            v-if="row.fail_reason || row.stop_reason"
            :content="row.fail_reason || row.stop_reason"
            placement="top"
          >
            <span class="rs-status" :class="statusClass[row.status] || 'skipped'">
              {{ statusLabel[row.status] || row.status }}
              <span class="scan-why" aria-hidden="true">?</span>
            </span>
          </el-tooltip>
          <span v-else class="rs-status" :class="statusClass[row.status] || 'skipped'">
            {{ statusLabel[row.status] || row.status }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="进度" :width="isCompact ? 84 : 140">
        <template #default="{ row }">
          <div class="rs-progress-cell">
            <span class="rs-bar">
              <span
                class="rs-bar__fill"
                :class="row.status === 'failed' ? 'danger' : row.status === 'completed' ? 'success' : 'warning'"
                :style="{ width: (row.progress || 0) + '%' }"
              />
            </span>
            <span class="rs-cell-sub rs-mono">{{ row.progress || 0 }}% · {{ row.scanned_count || 0 }}/{{ row.total_targets || 0 }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.vulns && !isCompact" label="漏洞" width="80" align="right">
        <template #default="{ row }">
          <span class="rs-num rs-strong" :class="row.vulns_found ? 'rs-text-danger' : 'rs-text-muted'">
            {{ row.vulns_found || 0 }}
          </span>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.date && !isCompact" label="创建时间" width="120">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ (row.created_at || '').split('T')[0] || '—' }}</span></template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="" width="96" fixed="right">
        <template #default="{ row }">
          <el-button size="small" text type="primary" @click.stop="goToScan(row)">打开</el-button>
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

// 手机上表格少列：只留「是谁 + 状态 + 一个关键数字」，细节进详情页看
const { isCompact, isNarrow } = useCompact()
const tasks = ref([])
const loadError = ref('') // 请求失败的原因。不修这个的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const loading = ref(false)
const activeChip = ref('all')

const strategyLabel = { quick: '快速', standard: '标准', deep: '深度', passive: '被动' }
const statusLabel = { pending: '等待中', running: '运行中', completed: '已完成', failed: '失败', stopped: '已停止' }
const statusClass = { pending: 'pending', running: 'running', completed: 'done', failed: 'failed', stopped: 'skipped' }

const allColumns = [
  { key: 'strategy', label: '策略' },
  { key: 'engines', label: '引擎' },
  { key: 'status', label: '状态' },
  { key: 'vulns', label: '漏洞数' },
  { key: 'date', label: '创建时间' },
]
const hidden = ref({})
const toggleColumn = (key) => { hidden.value = { ...hidden.value, [key]: !hidden.value[key] } }

const chips = computed(() => [
  { key: 'all', label: '全部任务', value: tasks.value.length, tone: 'muted' },
  { key: 'running', label: '运行中', value: tasks.value.filter((t) => t.status === 'running' || t.status === 'pending').length, tone: 'warning' },
  { key: 'completed', label: '已完成', value: tasks.value.filter((t) => t.status === 'completed').length, tone: 'success' },
  { key: 'failed', label: '失败 / 停止', value: tasks.value.filter((t) => t.status === 'failed' || t.status === 'stopped').length, tone: 'danger' },
  { key: 'vulns', label: '累计漏洞', value: tasks.value.reduce((a, t) => a + (t.vulns_found || 0), 0), tone: 'accent' },
])

const rows = computed(() => {
  const k = activeChip.value
  if (k === 'running') return tasks.value.filter((t) => t.status === 'running' || t.status === 'pending')
  if (k === 'completed') return tasks.value.filter((t) => t.status === 'completed')
  if (k === 'failed') return tasks.value.filter((t) => t.status === 'failed' || t.status === 'stopped')
  return tasks.value
})

const pickChip = (key) => {
  if (key === 'vulns') return // 「累计漏洞」是汇总数，不是筛选维度
  activeChip.value = activeChip.value === key ? 'all' : key
}

const load = async () => {
  loading.value = true
  loadError.value = ''
  try { const r = await api.get('/global/scans'); tasks.value = r.items || [] }
  catch (e) {
    tasks.value = []
    loadError.value = e?.friendlyMessage || e?.response?.data?.detail || e?.message || '请求失败，请检查后端服务'
  }
  finally { loading.value = false }
}

const goToScan = (row) => { router.push(p(`/projects/${row.project_id}/scanning`)) }

onMounted(load)
</script>

<style scoped>
/* 「?」是可悬浮的文字标记，不是图标：失败原因一整段塞进列里会把表撑宽 */
.scan-why {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 12px;
  height: 12px;
  margin-left: var(--rs-space-4);
  border-radius: 50%;
  background: var(--rs-bg-hover);
  color: var(--rs-text-secondary);
  font-family: var(--rs-font-mono);
  font-size: 9px;
  line-height: 1;
}

.rs-statbar {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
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

.rs-chip__label { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-chip__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-h2);
  font-weight: 700;
  line-height: 1.1;
  color: var(--rs-text-primary);
}

.rs-chip.is-warning .rs-chip__value { color: var(--rs-warning); }
.rs-chip.is-success .rs-chip__value { color: var(--rs-success); }
.rs-chip.is-danger .rs-chip__value { color: var(--rs-danger); }
.rs-chip.is-accent .rs-chip__value { color: var(--rs-accent); }

.rs-progress-cell { display: flex; flex-direction: column; gap: var(--rs-space-4); }
.rs-progress-cell .rs-bar { height: 4px; }


@media (max-width: 1280px) {
  .rs-statbar { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
</style>