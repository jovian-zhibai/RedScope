<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">扫描任务</h2>
        <p class="rs-page-head__desc">
          全部项目的扫描总视图，只读。扫描要在项目里发起，运行中的任务这里能看到实时进度。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="load" :loading="loading">刷新</el-button>
        <el-button type="primary" @click="$router.push('/v2/projects')">去项目管理</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="tasks" style="width: 100%;" @row-click="goToScan">
      <template #empty>
        <div v-if="loading" style="height: 160px" />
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

      <el-table-column label="任务" min-width="230">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.task_name }}</span>
            <span class="rs-cell-sub">{{ row.project_name }}</span>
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

      <el-table-column label="引擎" width="160">
        <template #default="{ row }">
          <div class="rs-engine-tags">
            <span v-for="e in (row.engines || []).slice(0, 3)" :key="e" class="rs-engine-tag">{{ e }}</span>
            <span v-if="(row.engines || []).length > 3" class="rs-cell-sub">+{{ row.engines.length - 3 }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="状态" width="110">
        <template #default="{ row }">
          <span class="rs-status" :class="statusClass[row.status] || 'skipped'">
            {{ statusLabel[row.status] || row.status }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="进度" width="160">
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

      <el-table-column label="漏洞" width="80" align="right">
        <template #default="{ row }">
          <span class="rs-num" :style="row.vulns_found ? 'color: var(--rs-danger); font-weight: 600' : 'color: var(--rs-text-placeholder)'">
            {{ row.vulns_found || 0 }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="创建时间" width="130">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ row.created_at?.split('T')[0] }}</span></template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import api from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { RsState } from '../components/ui'

const router = useRouter()
const { p } = useVersionPrefix()
const tasks = ref([])
const loadError = ref('') // 请求失败的原因。这个不顺带修的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const loading = ref(false)

const strategyLabel = { quick: '快速', standard: '标准', deep: '深度', passive: '被动' }
const statusLabel = { pending: '等待中', running: '运行中', completed: '已完成', failed: '失败', stopped: '已停止' }
const statusClass = { pending: 'pending', running: 'running', completed: 'done', failed: 'failed', stopped: 'skipped' }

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
.rs-progress-cell { display: flex; flex-direction: column; gap: var(--rs-space-4); }
.rs-progress-cell .rs-bar { height: 4px; }
</style>