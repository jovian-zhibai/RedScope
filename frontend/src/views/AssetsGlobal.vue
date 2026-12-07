<template>
  <div>
    <div style="display: flex; justify-content: space-between; margin-bottom: 16px;">
      <h2>资产管理 <span style="font-size: 14px; color: var(--rs-text-secondary); font-weight: normal;">{{ total }} 个资产</span></h2>
      <el-input v-model="searchText" placeholder="搜索主机/IP..." size="small" style="width: 240px;" @input="onSearch" />
    </div>

    <el-table v-if="assets.length || loading" v-loading="loading" :data="assets" style="width: 100%;" @row-click="goToAsset">
      <el-table-column prop="project_name" label="项目" width="140" />
      <el-table-column prop="host" label="主机" min-width="180" />
      <el-table-column prop="port" label="端口" width="80" />
      <el-table-column prop="application" label="应用" width="150" />
      <el-table-column prop="server" label="服务" width="120" />
      <el-table-column prop="importance" label="重要性" width="100">
        <template #default="{ row }">
          <span class="severity-badge" :class="row.importance === 'critical' ? 'critical' : row.importance === 'low' ? 'low' : 'medium'">
            {{ {critical:'核心', normal:'一般', low:'低'}[row.importance] || row.importance }}
          </span>
        </template>
      </el-table-column>
      <el-table-column prop="is_alive" label="存活" width="70">
        <template #default="{ row }">{{ row.is_alive ? '🟢' : '🔴' }}</template>
      </el-table-column>
    </el-table>
    <el-empty v-if="!loading && !assets.length" description="暂无资产">
      <template #description>
        <p style="margin-bottom: 8px;">{{ loadError || '暂无资产' }}</p>
        <p style="font-size: 12px; opacity: 0.65;">
          资产由 httpx / whatweb / nmap 扫描后自动入库
        </p>
      </template>
      <el-button type="primary" @click="$router.push('/v2/projects')">去项目管理</el-button>
    </el-empty>
  </div>
</template>
<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import api from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'

const router = useRouter()
const { p } = useVersionPrefix()
const assets = ref([])
const loadError = ref('')   // 请求失败的原因。这个不顺带修的话，网络一挂就显示「还没有xx」，用户以为数据丢了
const total = ref(0)
const loading = ref(false)
const searchText = ref('')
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
