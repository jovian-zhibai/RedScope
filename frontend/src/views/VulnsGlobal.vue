<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">漏洞管理</h2>
        <p class="rs-page-head__desc">
          跨项目的漏洞总视图，只读。点任意一行进入所属项目的漏洞列表，在那里做复测、误报标记和修复状态流转。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="$router.push('/v2/projects')">项目管理</el-button>
      </div>
    </div>

    <div class="rs-mini-strip">
      <div class="rs-mini">
        <span class="rs-mini__label">严重</span>
        <span class="rs-mini__value rs-mini__value--danger">{{ stats.critical || 0 }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">高危</span>
        <span class="rs-mini__value rs-mini__value--warning">{{ stats.high || 0 }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">总计</span>
        <span class="rs-mini__value">{{ stats.total || 0 }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">修复率</span>
        <span class="rs-mini__value rs-mini__value--success">
          {{ fixRate }}<span class="rs-kpi-unit">%</span>
        </span>
      </div>
    </div>

    <div class="rs-toolbar">
      <el-select v-model="filterSev" placeholder="全部等级" clearable style="width: 130px;" @change="load">
        <el-option value="critical" label="严重" /><el-option value="high" label="高危" />
        <el-option value="medium" label="中危" /><el-option value="low" label="低危" />
      </el-select>
      <el-select v-model="filterStatus" placeholder="全部状态" clearable style="width: 140px;" @change="load">
        <el-option value="unfixed" label="未修复" /><el-option value="fixing" label="修复中" />
        <el-option value="fixed" label="已修复" />
      </el-select>
      <span class="rs-toolbar__spacer" />
      <span class="rs-toolbar__hint">共 {{ findings.length }} 条</span>
    </div>

    <el-table v-loading="loading" :data="findings" style="width: 100%;" @row-click="goToFinding">
      <!-- 空状态用 el-table 自己的 #empty 插槽。
           原来在表格后面又放了一个 el-empty，空数据时「暂无数据」（表格内置）
           和「暂无漏洞」（外面这个）同时出现，看起来像两个错误。 -->
      <template #empty>
        <div v-if="loading" style="height: 160px" />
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
          @action="filterSev || filterStatus ? (filterSev = '', filterStatus = '', load()) : $router.push('/v2/projects')"
        />
      </template>

      <el-table-column label="等级" width="90">
        <template #default="{ row }"><span class="rs-sev" :class="row.severity">{{ sevLabel[row.severity] || row.severity }}</span></template>
      </el-table-column>

      <el-table-column label="漏洞" min-width="260">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.title }}</span>
            <span class="rs-cell-sub">{{ row.vuln_type }} · {{ row.found_by || '未知来源' }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="项目" width="160">
        <template #default="{ row }"><span class="rs-cell-sub">{{ row.project_name }}</span></template>
      </el-table-column>

      <el-table-column label="修复状态" width="110">
        <template #default="{ row }">
          <span class="rs-status" :class="fixClass[row.fix_status] || 'skipped'">
            {{ fixLabel[row.fix_status] || row.fix_status }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="发现时间" width="130">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ row.created_at?.split('T')[0] }}</span></template>
      </el-table-column>

      <el-table-column label="" width="60" fixed="right">
        <template #default><span class="rs-cell-sub">→</span></template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import api from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { RsState } from '../components/ui'

const router = useRouter()
const { p } = useVersionPrefix()
const findings = ref([])
const loadError = ref('') // 请求失败的原因。这个不顺带修的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const stats = ref({})
const loading = ref(false)
const filterSev = ref('')
const filterStatus = ref('')

const sevLabel = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
const fixLabel = { unfixed: '未修复', fixing: '修复中', fixed: '已修复', reopen: '复发' }
const fixClass = { unfixed: 'failed', fixing: 'pending', fixed: 'done', reopen: 'failed' }

/** 修复率：只在有数据时给，没有就显示 0 而不是 NaN */
const fixRate = computed(() => {
  const total = stats.value.total || 0
  if (!total) return 0
  const fixed = stats.value.fixed ?? 0
  return Math.round((fixed / total) * 100)
})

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
.rs-kpi-unit {
  font-size: 0.55em;
  margin-left: 1px;
  opacity: 0.7;
}
</style>