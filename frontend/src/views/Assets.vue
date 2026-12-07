<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <el-button text size="small" @click="$router.push(p(`/projects/${pid}`))">← 项目</el-button>
        <h2 class="rs-page-head__title">资产</h2>
        <p class="rs-page-head__desc">
          资产由扫描自动入库（httpx / whatweb / nmap），也可以手动添加。
          「范围内」表示在授权范围内，可以扫；范围外的目标不要动。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-input v-model="searchText" placeholder="搜索主机 / IP" clearable style="width: 220px;" @input="onSearch">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-button type="primary" @click="showAdd = true">添加资产</el-button>
      </div>
    </div>

    <div class="rs-mini-strip">
      <div class="rs-mini">
        <span class="rs-mini__label">资产总数</span>
        <span class="rs-mini__value">{{ totalAssets }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">存活</span>
        <span class="rs-mini__value rs-mini__value--success">{{ assetStats.alive || 0 }}</span>
      </div>
      <div class="rs-mini">
        <span class="rs-mini__label">范围外 / 待确认</span>
        <span class="rs-mini__value rs-mini__value--danger">{{ outOfScope }}</span>
      </div>
    </div>

    <el-table v-loading="loading" :data="assets" style="width: 100%;" @row-click="openDetail">
      <template #empty>
        <div v-if="loading" style="height: 160px" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="searchText ? '没有匹配的资产' : '这个项目还没有资产'"
          :description="
            searchText
              ? '换个主机名或 IP 再试。'
              : '资产来自扫描自动入库；也可以手动添加，或在项目页导入 CSV / Nessus。'
          "
          :action-text="searchText ? '清空搜索' : '添加第一个资产'"
          inline
          bare
          @retry="load"
          @action="searchText ? (searchText = '', load()) : (showAdd = true)"
        />
      </template>

      <el-table-column label="主机" min-width="200">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title rs-mono">{{ row.host }}</span>
            <span class="rs-cell-sub">{{ row.asset_type }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column label="端口" width="90" align="right">
        <template #default="{ row }"><span class="rs-num">{{ row.port || '—' }}</span></template>
      </el-table-column>

      <el-table-column label="应用" min-width="150">
        <template #default="{ row }">
          <span>{{ row.application || '—' }}</span>
          <span v-if="row.app_version" class="rs-cell-sub rs-mono"> {{ row.app_version }}</span>
        </template>
      </el-table-column>

      <el-table-column label="服务" width="120">
        <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ row.server || '—' }}</span></template>
      </el-table-column>

      <el-table-column label="重要性" width="120">
        <template #default="{ row }">
          <!-- 就地改：核心资产要能标出来，原来只能删了重建 -->
          <el-select
            :model-value="row.importance || 'normal'"
            size="small"
            style="width: 96px"
            @click.stop
            @change="(v) => updateImportance(row, v)"
          >
            <el-option value="critical" label="核心" />
            <el-option value="normal" label="一般" />
            <el-option value="low" label="低" />
            <el-option value="deprecated" label="废弃" />
          </el-select>
        </template>
      </el-table-column>

      <el-table-column label="范围" width="100">
        <template #default="{ row }">
          <span class="rs-status" :class="row.scope_status === 'in_scope' ? 'done' : row.scope_status === 'pending_confirm' ? 'pending' : 'failed'">
            {{ scopeLabel[row.scope_status] || '未知' }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="存活" width="90">
        <template #default="{ row }">
          <span class="rs-status" :class="row.is_alive ? 'done' : 'failed'">
            {{ row.is_alive ? '在线' : '不可达' }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="操作" width="150" fixed="right">
        <template #default="{ row }">
          <div class="rs-btn-row">
            <el-button size="small" text type="primary" @click.stop="quickScan(row)">扫描</el-button>
            <el-button size="small" text type="danger" @click.stop="deleteAsset(row)">删除</el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>

    <el-pagination
      v-if="totalAssets > pageSize"
      :current-page="currentPage"
      :page-size="pageSize"
      :total="totalAssets"
      @current-change="(p) => { currentPage = p; load() }"
      layout="prev, pager, next, total"
      style="margin-top: 12px; justify-content: flex-end;"
    />

    <el-drawer v-model="showDetail" :title="detailAsset?.host || '资产详情'" size="500px">
      <div v-if="detailAsset" class="rs-drawer-body">
        <div class="rs-fact-grid">
          <div class="rs-fact">
            <span class="rs-fact__label">类型</span>
            <span class="rs-fact__value">{{ detailAsset.asset_type }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">端口</span>
            <span class="rs-fact__value rs-mono">{{ detailAsset.port || '—' }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">应用</span>
            <span class="rs-fact__value">{{ detailAsset.application || '—' }} {{ detailAsset.app_version || '' }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">服务</span>
            <span class="rs-fact__value rs-mono">{{ detailAsset.server || '—' }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">操作系统</span>
            <span class="rs-fact__value">{{ detailAsset.os || '—' }}</span>
          </div>
          <div class="rs-fact">
            <span class="rs-fact__label">存活</span>
            <span class="rs-status" :class="detailAsset.is_alive ? 'done' : 'failed'">
              {{ detailAsset.is_alive ? '在线' : '不可达' }}
            </span>
          </div>
        </div>

        <div class="rs-section" style="margin-top: 20px;">
          <h3 class="rs-section__title">快捷操作</h3>
        </div>
        <div class="rs-btn-row">
          <el-button type="primary" size="small" @click="quickScan(detailAsset)">端口扫描</el-button>
          <el-button size="small" @click="quickScan(detailAsset, 'deep')">深度扫描</el-button>
        </div>

        <div v-if="detailAsset.fingerprints">
          <div class="rs-section" style="margin-top: 20px;">
            <h3 class="rs-section__title">指纹信息</h3>
          </div>
          <pre class="rs-code">{{ JSON.stringify(detailAsset.fingerprints, null, 2) }}</pre>
        </div>
      </div>
    </el-drawer>

    <el-dialog v-model="showAdd" title="添加资产" width="480px" class="rs-dialog--sm">
      <el-form :model="form" label-width="80px">
        <el-form-item label="类型">
          <el-select v-model="form.asset_type">
            <el-option value="ip" label="IP" /><el-option value="domain" label="域名" /><el-option value="url" label="URL" />
          </el-select>
        </el-form-item>
        <el-form-item label="主机" required>
          <el-input v-model="form.host" placeholder="IP 或域名" />
        </el-form-item>
        <el-form-item label="端口"><el-input-number v-model="form.port" :min="1" :max="65535" /></el-form-item>
        <el-form-item label="重要性">
          <el-select v-model="form.importance">
            <el-option value="critical" label="核心" /><el-option value="normal" label="一般" /><el-option value="low" label="低" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showAdd = false">取消</el-button>
        <el-button type="primary" @click="addAsset" :loading="adding">{{ adding ? '添加中…' : '添加' }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import api from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { RsState } from '../components/ui'

const route = useRoute()
const router = useRouter()
const { p } = useVersionPrefix()
const pid = route.params.id
const assets = ref([])
const totalAssets = ref(0)
const assetStats = ref({})
const showAdd = ref(false)
const showDetail = ref(false)
const detailAsset = ref(null)
const searchText = ref('')
const form = ref({ asset_type: 'ip', host: '', port: null, importance: 'normal' })

const loading = ref(true)
const adding = ref(false)
const loadError = ref('')

const pageSize = ref(20)
const currentPage = ref(1)

const importanceLabel = { critical: '核心', normal: '一般', low: '低', deprecated: '废弃' }
const scopeLabel = { in_scope: '范围内', out_of_scope: '范围外', pending_confirm: '待确认' }

const outOfScope = computed(() =>
  assets.value.filter((a) => a.scope_status && a.scope_status !== 'in_scope').length,
)

let searchTimer = null
const onSearch = () => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => { currentPage.value = 1; load() }, 300)
}

const load = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const params = { page: currentPage.value, page_size: pageSize.value }
    if (searchText.value) params.search = searchText.value
    const [res, st] = await Promise.all([
      api.get(`/projects/${pid}/assets`, { params }),
      api.get(`/projects/${pid}/assets/stats`),
    ])
    assets.value = res.items || []
    totalAssets.value = res.total || 0
    assetStats.value = st
  } catch (e) {
    // 失败要显示原因，不能悄悄变成「没有资产」
    loadError.value = e.response?.data?.detail || e.friendlyMessage || e.message || '加载资产失败'
  } finally {
    loading.value = false
  }
}

const addAsset = async () => {
  if (!form.value.host) { ElMessage.warning('请输入主机地址'); return }
  adding.value = true
  try {
    await api.post(`/projects/${pid}/assets`, form.value)
    showAdd.value = false
    ElMessage.success(`已添加资产 ${form.value.host}`)
    form.value = { asset_type: 'ip', host: '', port: null, importance: 'normal' }
    await load()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '添加失败')
  } finally {
    adding.value = false
  }
}

/** 资产重要性：核心资产要参与风险加权，标错了直接影响报告结论 */
const updateImportance = async (row, value) => {
  if (value === row.importance) return
  try {
    await api.put(`/projects/${pid}/assets/${row.id}`, { importance: value })
    row.importance = value
    ElMessage.success(`${row.host} 标为「${importanceLabel[value] || value}」`)
    await load()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '更新失败')
  }
}

const openDetail = (row) => {
  detailAsset.value = row
  showDetail.value = true
}

const deleteAsset = async (row) => {
  try {
    await ElMessageBox.confirm(
      `将删除资产「${row.host}」及其关联的指纹信息。已产生的漏洞记录不受影响。`,
      '删除资产',
      { type: 'warning', confirmButtonText: '确认删除', cancelButtonText: '取消' }
    )
    await api.delete(`/projects/${pid}/assets/${row.id}`)
    ElMessage.success(`「${row.host}」已删除`)
    await load()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error('删除失败')
  }
}

const quickScan = async (asset, strategy = 'quick') => {
  try {
    await api.post(`/projects/${pid}/scans`, {
      task_name: `扫描 ${asset.host}`,
      scan_strategy: strategy,
      targets: [asset.host + (asset.port ? `:${asset.port}` : '')],
    })
    ElMessage.success('扫描任务已创建，即将跳转')
    showDetail.value = false
    router.push(p(`/projects/${pid}/scanning`))
  } catch (e) {
    const detail = e.response?.data?.detail
    ElMessage.error(detail?.message || '创建扫描失败')
  }
}

onMounted(load)
</script>

<style scoped>
.rs-mini-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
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

.rs-mini__value--success { color: var(--rs-success); }
.rs-mini__value--danger { color: var(--rs-danger); }

.rs-cell-stack { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.rs-cell-title { font-size: var(--rs-fs-body); font-weight: 500; color: var(--rs-text-primary); }
.rs-cell-sub { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-drawer-body { display: flex; flex-direction: column; }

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

.rs-code {
  padding: var(--rs-space-12);
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  overflow: auto;
}

@media (max-width: 1280px) {
  .rs-mini-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>