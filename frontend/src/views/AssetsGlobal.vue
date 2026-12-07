<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">资产管理</h2>
        <p class="rs-page-head__desc">
          跨项目的资产总视图，只读。点行进入所属项目的资产列表，在那里能改重要性、发起端口扫描。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-input v-model="searchText" placeholder="搜索主机 / IP" clearable class="rs-w-240" @input="onSearch">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-button @click="$router.push('/v2/projects')">项目管理</el-button>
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
      <span class="rs-toolbar__hint">资产由 httpx / whatweb / nmap 扫描后自动入库</span>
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
      <span class="rs-toolbar__hint">共 {{ total }} 条</span>
    </div>

    <el-table v-loading="loading" :data="rows" class="rs-w-full" @row-click="goToAsset">
      <template #empty>
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="searchText ? '没有匹配的资产' : '还没有资产'"
          :description="
            searchText
              ? '换个主机名或 IP 再试。'
              : '资产在扫描后自动入库。先去项目里配好授权范围和目标，起一轮扫描。'
          "
          :action-text="searchText ? '清空搜索' : '去项目管理'"
          inline
          bare
          @retry="load"
          @action="searchText ? (searchText = '', load()) : $router.push('/v2/projects')"
        />
      </template>

      <el-table-column label="主机" :min-width="isCompact ? 160 : 210">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title rs-mono">{{ row.host }}</span>
            <span class="rs-cell-sub">{{ row.project_name }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.port && !isCompact" label="端口" width="90" align="right">
        <template #default="{ row }"><span class="rs-num">{{ row.port || '—' }}</span></template>
      </el-table-column>

      <el-table-column v-if="!hidden.app && !isCompact" label="应用" min-width="160">
        <template #default="{ row }">
          <span>{{ row.application || '—' }}</span>
          <span v-if="row.app_version" class="rs-cell-sub rs-mono"> {{ row.app_version }}</span>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.server && !isCompact" label="服务" width="130">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ row.server || '—' }}</span></template>
      </el-table-column>

      <el-table-column v-if="!hidden.importance && !isCompact" label="重要性" width="100">
        <template #default="{ row }">
          <span class="rs-sev" :class="row.importance === 'critical' ? 'critical' : row.importance === 'low' ? 'low' : 'medium'">
            {{ importanceLabel[row.importance] || row.importance }}
          </span>
        </template>
      </el-table-column>

      <el-table-column v-if="!hidden.alive" label="存活" width="100">
        <template #default="{ row }">
          <span class="rs-status" :class="row.is_alive ? 'done' : 'failed'">
            {{ row.is_alive ? '在线' : '不可达' }}
          </span>
        </template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="" width="96" fixed="right">
        <template #default="{ row }">
          <el-button size="small" text type="primary" @click.stop="goToAsset(row)">打开</el-button>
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
const assets = ref([])
const loadError = ref('') // 请求失败的原因。不修这个的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const total = ref(0)
const loading = ref(false)
const searchText = ref('')
const activeChip = ref('all')

const importanceLabel = { critical: '核心', normal: '一般', low: '低', deprecated: '废弃' }

const allColumns = [
  { key: 'port', label: '端口' },
  { key: 'app', label: '应用' },
  { key: 'server', label: '服务' },
  { key: 'importance', label: '重要性' },
  { key: 'alive', label: '存活' },
]
const hidden = ref({})
const toggleColumn = (key) => { hidden.value = { ...hidden.value, [key]: !hidden.value[key] } }

/** 统计条由已加载的行派生，不额外请求 */
const chips = computed(() => {
  const alive = assets.value.filter((a) => a.is_alive).length
  const critical = assets.value.filter((a) => a.importance === 'critical').length
  return [
    { key: 'all', label: '全部', value: total.value, tone: 'muted' },
    { key: 'alive', label: '在线', value: alive, tone: 'success' },
    { key: 'dead', label: '不可达', value: assets.value.length - alive, tone: 'danger' },
    { key: 'critical', label: '核心资产', value: critical, tone: 'warning' },
  ]
})

const rows = computed(() => {
  if (activeChip.value === 'alive') return assets.value.filter((a) => a.is_alive)
  if (activeChip.value === 'dead') return assets.value.filter((a) => !a.is_alive)
  if (activeChip.value === 'critical') return assets.value.filter((a) => a.importance === 'critical')
  return assets.value
})

const pickChip = (key) => { activeChip.value = activeChip.value === key ? 'all' : key }

let searchTimer = null

const load = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const params = {}
    if (searchText.value) params.search = searchText.value
    const r = await api.get('/global/assets', { params })
    assets.value = r.items || []
    total.value = r.total || 0
  } catch (e) {
    assets.value = []
    loadError.value = e?.friendlyMessage || e?.response?.data?.detail || e?.message || '请求失败，请检查后端服务'
  }
  finally { loading.value = false }
}

const onSearch = () => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(load, 300)
}

const goToAsset = (row) => { router.push(p(`/projects/${row.project_id}/assets`)) }

onMounted(load)
</script>

<style scoped>
.rs-statbar {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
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

.rs-chip.is-success .rs-chip__value { color: var(--rs-success); }
.rs-chip.is-danger .rs-chip__value { color: var(--rs-danger); }
.rs-chip.is-warning .rs-chip__value { color: var(--rs-warning); }


@media (max-width: 1280px) {
  .rs-statbar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>