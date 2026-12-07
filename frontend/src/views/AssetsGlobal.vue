<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">资产管理</h2>
        <p class="rs-page-head__desc">
          跨项目的资产总视图，只读。点任意一行进入所属项目的资产列表，在那里能改重要性、加端口扫描。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-input v-model="searchText" placeholder="搜索主机 / IP" clearable style="width: 240px;" @input="onSearch">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-button @click="$router.push('/v2/projects')">项目管理</el-button>
      </div>
    </div>

    <div class="rs-toolbar">
      <span class="rs-toolbar__hint">共 {{ total }} 个资产</span>
      <span class="rs-toolbar__spacer" />
      <span class="rs-toolbar__hint">资产由 httpx / whatweb / nmap 扫描后自动入库</span>
    </div>

    <el-table v-loading="loading" :data="assets" style="width: 100%;" @row-click="goToAsset">
      <template #empty>
        <div v-if="loading" style="height: 160px" />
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

      <el-table-column label="主机" min-width="200">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title rs-mono">{{ row.host }}</span>
            <span class="rs-cell-sub">{{ row.project_name }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="端口" width="90" align="right">
        <template #default="{ row }"><span class="rs-num">{{ row.port || '—' }}</span></template>
      </el-table-column>

      <el-table-column label="应用" min-width="150">
        <template #default="{ row }"><span>{{ row.application || '—' }}</span></template>
      </el-table-column>

      <el-table-column label="服务" width="130">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ row.server || '—' }}</span></template>
      </el-table-column>

      <el-table-column label="重要性" width="100">
        <template #default="{ row }">
          <span class="rs-sev" :class="row.importance === 'critical' ? 'critical' : row.importance === 'low' ? 'low' : 'medium'">
            {{ importanceLabel[row.importance] || row.importance }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="存活" width="100">
        <template #default="{ row }">
          <span class="rs-status" :class="row.is_alive ? 'done' : 'failed'">
            {{ row.is_alive ? '在线' : '不可达' }}
          </span>
        </template>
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
const assets = ref([])
const loadError = ref('') // 请求失败的原因。这个不顺带修的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const total = ref(0)
const loading = ref(false)
const searchText = ref('')

const importanceLabel = { critical: '核心', normal: '一般', low: '低', deprecated: '废弃' }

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