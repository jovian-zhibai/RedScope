<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">项目管理</h2>
        <p class="rs-page-head__desc">
          一个项目 = 一份授权 + 一个目标范围。扫描、漏洞、报告都挂在项目下面，
          实战模式的授权期是合规凭证，别填错。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="openTemplates">从模板创建</el-button>
        <el-button type="primary" @click="editingId = null; resetForm(); showCreate = true">新建项目</el-button>
      </div>
    </div>

    <!-- 概览条：从列表本身派生。点击即筛选 —— 看到「授权 30 天内到期 3」
         应该一下就能把那 3 个列出来，而不是自己去表里找。 -->
    <RsFacets v-model="statusFilter" :items="facetItems" label="项目统计与筛选" />

    <div class="rs-toolbar">
      <el-input v-model="keyword" placeholder="搜索项目名 / 客户名" clearable class="rs-w-280">
        <template #prefix><el-icon><Search /></el-icon></template>
      </el-input>
      <el-radio-group v-model="modeFilter" size="small">
        <el-radio-button value="all">全部</el-radio-button>
        <el-radio-button value="combat">实战</el-radio-button>
        <el-radio-button value="range">靶场</el-radio-button>
        <el-radio-button value="research">研究</el-radio-button>
      </el-radio-group>
      <span class="rs-toolbar__spacer" />
      <span class="rs-toolbar__hint">共 {{ filtered.length }} 个项目</span>
    </div>

    <el-table
      v-loading="loading"
      :data="pagedProjects"
      class="rs-w-full"
      row-class-name="dark-row"
      @row-click="goToProject"
    >
      <!-- 空状态分两种：请求失败 vs 确实没有项目。
           以前都显示「暂无数据」，客户看到红字报错配「暂无数据」会以为数据被删了。 -->
      <template #empty>
        <!-- 加载中不要显示空状态：遮罩是半透明的，下面的字能透出来 -->
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="keyword || modeFilter !== 'all' ? '没有匹配的项目' : '还没有项目'"
          :description="
            keyword || modeFilter !== 'all'
              ? '换个关键词或切回「全部」试试。'
              : '渗透测试从建一个项目开始：填客户名、授权期和测试范围，之后的扫描和报告都会归档在这里。'
          "
          :action-text="keyword || modeFilter !== 'all' ? '清空筛选' : '新建项目'"
          inline
          bare
          @retry="loadProjects"
          @action="keyword || modeFilter !== 'all' ? resetFilter() : (showCreate = true)"
        />
      </template>

      <el-table-column label="项目" :min-width="isCompact ? 160 : 260">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-cell-title">{{ row.name }}</span>
            <span class="rs-cell-sub">{{ row.client_name || '未填客户名' }}</span>
          </div>
        </template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="模式" width="90">
        <template #default="{ row }">
          <span class="rs-sev" :class="row.mode === 'combat' ? 'critical' : row.mode === 'range' ? 'medium' : 'low'">
            {{ modeLabel[row.mode] || row.mode }}
          </span>
        </template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="资产" width="80" align="right">
        <template #default="{ row }"><span class="rs-num">{{ row.asset_count ?? 0 }}</span></template>
      </el-table-column>

      <el-table-column v-if="!isCompact" label="漏洞" width="80" align="right">
        <template #default="{ row }">
          <span class="rs-num" :class="{ 'rs-text-warning': row.finding_count }">{{ row.finding_count ?? 0 }}</span>
        </template>
      </el-table-column>

      <el-table-column label="状态" :width="isCompact ? 88 : 110">
        <template #default="{ row }">
          <span class="rs-status" :class="statusClass[row.status] || 'skipped'">
            {{ statusLabel[row.status] || row.status }}
          </span>
        </template>
      </el-table-column>

      <el-table-column label="授权截止" :width="isCompact ? 96 : 130">
        <template #default="{ row }">
          <span v-if="row.auth_end_date" class="rs-mono" :class="expiringClass(row.auth_end_date)">
            {{ row.auth_end_date }}
          </span>
          <span v-else class="rs-cell-sub">—</span>
        </template>
      </el-table-column>

      <el-table-column v-if="!isNarrow" label="创建时间" width="120">
        <template #default="{ row }">
          <span class="rs-mono rs-cell-sub">{{ row.created_at?.split('T')[0] }}</span>
        </template>
      </el-table-column>

      <!-- 操作列：原来表格没有任何操作入口，建错的项目只能去 API 删 -->
      <el-table-column v-if="!isCompact" label="操作" width="140" fixed="right">
        <template #default="{ row }">
          <div class="rs-btn-row">
            <el-button size="small" text type="primary" @click.stop="router.push('/v2/projects/' + row.id)">
              进入
            </el-button>
            <el-button size="small" text @click.stop="openEdit(row)">编辑</el-button>
            <el-button size="small" text type="danger" @click.stop="removeProject(row)">
              删除
            </el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>

    <el-pagination
      v-if="filtered.length > pageSize"
      :current-page="currentPage"
      :page-size="pageSize"
      :total="filtered.length"
      @current-change="currentPage = $event"
      layout="prev, pager, next, total"
      class="rs-mt-16 pager-end"
    />

    <el-dialog v-model="showCreate" :title="editingId ? '编辑项目' : '新建项目'" width="560px" class="rs-dialog--md">
      <el-form :model="form" label-width="100px">
        <el-form-item label="项目名称" required>
          <el-input v-model="form.name" placeholder="如：XX公司渗透测试" />
        </el-form-item>
        <el-form-item label="项目模式" required>
          <el-radio-group v-model="form.mode">
            <el-radio-button value="combat">实战模式</el-radio-button>
            <el-radio-button value="range">靶场模式</el-radio-button>
            <el-radio-button value="research">研究模式</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <template v-if="form.mode === 'combat'">
          <div class="rs-form-note">
            实战模式要求客户名与授权期为必填 —— 这是证明测试已获授权的凭证。
          </div>
          <el-form-item label="客户名称">
            <el-input v-model="form.client_name" placeholder="委托方全称，会写进报告封面" />
          </el-form-item>
          <el-form-item label="授权开始">
            <el-date-picker v-model="form.auth_start_date" type="date" value-format="YYYY-MM-DD" class="rs-w-full" />
          </el-form-item>
          <el-form-item label="授权截止">
            <el-date-picker v-model="form.auth_end_date" type="date" value-format="YYYY-MM-DD" class="rs-w-full" />
          </el-form-item>
        </template>
        <el-form-item label="描述">
          <el-input v-model="form.description" type="textarea" :rows="3" placeholder="测试范围、联系人、约定窗口等" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" @click="editingId ? updateProject() : createProject()" :loading="creating">
          {{ creating ? '正在保存…' : editingId ? '保存修改' : '创建项目' }}
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="showTemplates" title="从模板创建项目" width="600px" class="rs-dialog--md">
      <RsState
        v-if="!templates.length"
        state="empty"
        title="还没有项目模板"
        description="在项目详情页把配置好的项目「保存为模板」，下次同类型项目可以直接套用授权范围、扫描策略和引擎组合；也可以在这里空白新建一个。"
        inline
      >
        <template #actions>
          <el-button size="small" @click="showTemplates = false; showNewTemplate = true">空白新建模板</el-button>
        </template>
      </RsState>
      <div v-else class="rs-tpl-list">
        <div
          v-for="t in templates"
          :key="t.id"
          class="rs-tpl"
          :class="{ 'is-selected': selectedTemplate === t.id }"
          @click="selectedTemplate = t.id"
        >
          <div class="rs-tpl__main">
            <span class="rs-cell-title">{{ t.name }}</span>
            <span class="rs-cell-sub">{{ t.description || '无说明' }}</span>
          </div>
          <span class="rs-sev" :class="t.mode === 'combat' ? 'critical' : t.mode === 'range' ? 'medium' : 'low'">
            {{ modeLabel[t.mode] || t.mode }}
          </span>
        </div>
      </div>
      <el-form v-if="selectedTemplate" label-width="80px" class="rs-mt-16">
        <el-form-item label="项目名称">
          <el-input v-model="templateProjectName" placeholder="新项目名称" />
        </el-form-item>
        <el-form-item label="客户名称">
          <el-input v-model="templateClientName" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showTemplates = false">取消</el-button>
        <el-button :disabled="!templates.length" @click="showTemplates = false; showNewTemplate = true">空白新建模板</el-button>
        <el-button type="primary" :disabled="!selectedTemplate" @click="createFromTemplate">创建</el-button>
      </template>
    </el-dialog>

    <!-- 空白新建模板：不依赖已有项目，把「一次交付的标准配置」固定下来 -->
    <el-dialog v-model="showNewTemplate" title="新建项目模板" width="520px" class="rs-dialog--md">
      <el-form :model="templateForm" label-width="96px">
        <el-form-item label="模板名称" required>
          <el-input v-model="templateForm.name" placeholder="如：政企内网标准渗透" />
        </el-form-item>
        <el-form-item label="项目模式">
          <el-radio-group v-model="templateForm.mode">
            <el-radio-button value="combat">实战</el-radio-button>
            <el-radio-button value="range">靶场</el-radio-button>
            <el-radio-button value="research">研究</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="扫描强度">
          <el-select v-model="templateForm.scan_intensity" class="rs-w-full">
            <el-option value="light" label="轻度 · 只跑存活与指纹" />
            <el-option value="standard" label="标准 · nmap + nuclei" />
            <el-option value="deep" label="深度 · 加 httpx 与目录爆破" />
          </el-select>
        </el-form-item>
        <el-form-item label="最大并发">
          <el-input-number v-model="templateForm.max_concurrency" :min="1" :max="200" />
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="templateForm.description" type="textarea" :rows="2" placeholder="这个模板适用于什么场景" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showNewTemplate = false">取消</el-button>
        <el-button type="primary" :loading="savingTemplate" @click="createTemplate">保存模板</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import api from '../stores/api'
import { useVersionPrefix } from '../composables/useVersionPrefix'
import { useCompact } from '../composables/useCompact'
import { RsState, RsFacets } from '../components/ui'

const router = useRouter()
const route = useRoute()
const { p } = useVersionPrefix()

// 手机上表格要少列：只留「是谁 + 状态 + 一个关键数字」
const { isCompact, isNarrow } = useCompact()

const loading = ref(true) // 初始 true：首屏就是加载态，不然会闪一下空状态
const projects = ref([])
const showCreate = ref(false)
const creating = ref(false)
const editingId = ref(null)
const form = ref({ name: '', mode: 'combat', description: '', client_name: '', auth_start_date: '', auth_end_date: '' })
const showTemplates = ref(false)
const templates = ref([])
const selectedTemplate = ref(null)
const templateProjectName = ref('')
const templateClientName = ref('')

const keyword = ref('')
const modeFilter = ref('all')
const statusFilter = ref('')
const pageSize = ref(20)
const currentPage = ref(1)

// 空白新建模板（POST /templates）：不依赖已有项目，先把标准配置存下来
const showNewTemplate = ref(false)
const savingTemplate = ref(false)
const templateForm = ref({ name: '', mode: 'combat', scan_intensity: 'standard', max_concurrency: 50, description: '' })

const modeLabel = { combat: '实战', range: '靶场', research: '研究' }
const statusLabel = { active: '进行中', paused: '已暂停', completed: '已完成', archived: '已归档' }
const statusClass = { active: 'running', paused: 'pending', completed: 'done', archived: 'skipped' }

const filtered = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  return projects.value.filter((row) => {
    if (modeFilter.value !== 'all' && row.mode !== modeFilter.value) return false
    if (statusFilter.value === 'active' && row.status !== 'active') return false
    if (statusFilter.value === 'completed' && row.status !== 'completed') return false
    if (statusFilter.value === 'expiring' && !isExpiringSoon(row)) return false
    if (!kw) return true
    return (
      (row.name || '').toLowerCase().includes(kw) ||
      (row.client_name || '').toLowerCase().includes(kw)
    )
  })
})

const pagedProjects = computed(() => {
  const start = (currentPage.value - 1) * pageSize.value
  return filtered.value.slice(start, start + pageSize.value)
})

/** 概览条：授权 30 天内到期要在第一屏就看见，这是合规风险 */
const isExpiringSoon = (row) => {
  if (!row.auth_end_date) return false
  const now = Date.now()
  const t = new Date(row.auth_end_date + 'T23:59:59').getTime()
  return t >= now && t <= now + 30 * 24 * 3600 * 1000
}

const counts = computed(() => {
  let active = 0
  let completed = 0
  let expiring = 0
  for (const row of projects.value) {
    if (row.status === 'active') active++
    if (row.status === 'completed') completed++
    if (isExpiringSoon(row)) expiring++
  }
  return { active, completed, expiring }
})

/** 统计条同时承担筛选：key 为空的项是纯展示 */
const facetItems = computed(() => [
  { key: '', label: '项目总数', value: projects.value.length },
  { key: 'active', label: '进行中', value: counts.value.active, tone: 'accent' },
  { key: 'expiring', label: '授权 30 天内到期', value: counts.value.expiring, tone: 'danger', hint: '合规风险' },
  { key: 'completed', label: '已完成', value: counts.value.completed, tone: 'success' },
])

function expiringClass(date) {
  const t = new Date(date + 'T23:59:59').getTime()
  if (t < Date.now()) return 'rs-expired'
  if (t - Date.now() <= 30 * 24 * 3600 * 1000) return 'rs-expiring'
  return ''
}

const resetFilter = () => {
  keyword.value = ''
  modeFilter.value = 'all'
  statusFilter.value = ''
  currentPage.value = 1
}

const removeProject = async (row) => {
  try {
    await ElMessageBox.confirm(
      `确认删除项目「${row.name}」？\n该项目下的资产、漏洞、扫描记录会一并删除，不可恢复。`,
      '删除项目',
      { type: 'warning', confirmButtonText: '确认删除', cancelButtonText: '取消' }
    )
  } catch { return }
  try {
    await api.delete(`/projects/${row.id}`)
    ElMessage.success(`「${row.name}」已删除`)
    await loadProjects()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '删除失败')
  }
}

// loadError 用来区分「真的没有项目」和「请求挂了」。
// 之前两种情况都走 el-table 的「暂无数据」，客户会以为项目被删了。
const loadError = ref('')

const loadProjects = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const res = await api.get('/projects')
    projects.value = res.items || []
  } catch (e) {
    // 把真实原因带出来：401 是登录过期，500 是服务端，超时是网络
    const status = e?.response?.status
    // 优先用拦截器翻译好的中文提示（超时 / 断网 / 422 都能说清楚）
    const detail = e?.response?.data?.detail
    let msg = e?.friendlyMessage || '加载项目失败'
    if (!e?.friendlyMessage) {
      if (status === 401) msg = '登录已过期，请重新登录'
      else if (status === 403) msg = '没有权限查看项目列表'
      else if (status >= 500) msg = `服务端错误（${status}），请查看后端日志`
      else if (detail) msg = `加载项目失败：${detail}`
    }
    loadError.value = msg
    ElMessage.error(msg)
  } finally {
    // 这一条原来漏了：请求结束必须落回非加载态，否则遮罩永远盖着
    loading.value = false
  }
}

/** 编辑项目：建错名字、填错授权期都要能改 —— 原来只能删掉重建 */
const openEdit = (row) => {
  editingId.value = row.id
  form.value = {
    name: row.name || '',
    mode: row.mode || 'combat',
    description: row.description || '',
    client_name: row.client_name || '',
    auth_start_date: row.auth_start_date || '',
    auth_end_date: row.auth_end_date || '',
  }
  showCreate.value = true
}

const updateProject = async () => {
  if (!form.value.name) { ElMessage.warning('请输入项目名称'); return }
  creating.value = true
  try {
    await api.put(`/projects/${editingId.value}`, form.value)
    showCreate.value = false
    ElMessage.success(`「${form.value.name}」已保存`)
    editingId.value = null
    resetForm()
    await loadProjects()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '保存失败')
  } finally { creating.value = false }
}

const resetForm = () => {
  form.value = { name: '', mode: 'combat', description: '', client_name: '', auth_start_date: '', auth_end_date: '' }
}

const createProject = async () => {
  if (!form.value.name) { ElMessage.warning('请输入项目名称'); return }
  creating.value = true
  try {
    const res = await api.post('/projects', form.value)
    showCreate.value = false
    resetForm()
    router.push(p(`/projects/${res.id}`))
  } catch (e) { ElMessage.error(e.response?.data?.detail || '创建失败') }
  finally { creating.value = false }
}

const goToProject = (row) => router.push(p(`/projects/${row.id}`))

const loadTemplates = async () => {
  try { const res = await api.get('/templates'); templates.value = res.items || [] } catch {}
}

const openTemplates = async () => {
  await loadTemplates()
  showTemplates.value = true
}

const createTemplate = async () => {
  if (!templateForm.value.name.trim()) { ElMessage.warning('请输入模板名称'); return }
  savingTemplate.value = true
  try {
    await api.post('/templates', {
      name: templateForm.value.name.trim(),
      description: templateForm.value.description,
      mode: templateForm.value.mode,
      scan_intensity: templateForm.value.scan_intensity,
      max_concurrency: templateForm.value.max_concurrency,
      scope_rules: [],
      engines: [],
      checklist_ids: [],
    })
    showNewTemplate.value = false
    templateForm.value = { name: '', mode: 'combat', scan_intensity: 'standard', max_concurrency: 50, description: '' }
    await loadTemplates()
    showTemplates.value = true
    ElMessage.success('模板已保存，可直接套用')
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '模板保存失败')
  } finally { savingTemplate.value = false }
}

const createFromTemplate = async () => {
  if (!selectedTemplate.value) return
  try {
    const res = await api.post(`/templates/apply/${selectedTemplate.value}`, {
      name: templateProjectName.value || '新项目',
      client_name: templateClientName.value,
    })
    showTemplates.value = false
    ElMessage.success(`项目已创建：${res.name}`)
    router.push(p(`/projects/${res.id}`))
  } catch (e) { ElMessage.error('创建失败') }
}

onMounted(async () => {
  await loadProjects()
  await loadTemplates()
  if (route.query.action === 'create') showCreate.value = true
})
</script>

<style scoped>
.rs-toolbar {
  display: flex;
  align-items: center;
  gap: var(--rs-space-12);
  margin-bottom: var(--rs-space-16);
  flex-wrap: wrap;
}

.rs-toolbar__spacer { flex: 1; }

.rs-toolbar__hint {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-cell-stack {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.rs-cell-title {
  font-size: var(--rs-fs-body);
  font-weight: 500;
  color: var(--rs-text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.rs-cell-sub {
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.rs-expiring { color: var(--rs-warning); }
.rs-expired { color: var(--rs-danger); }

.rs-form-note {
  margin: 0 0 var(--rs-space-12) 100px;
  padding: var(--rs-space-8) var(--rs-space-12);
  border-radius: var(--rs-r-1);
  background: var(--rs-accent-dim);
  border: 1px solid var(--rs-accent-glow);
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

.rs-tpl-list {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-8);
}

.rs-tpl {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-12);
  padding: var(--rs-space-12);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.rs-tpl:hover { border-color: var(--rs-border-strong); }

.rs-tpl.is-selected {
  border-color: var(--rs-accent);
  background: var(--rs-accent-dim);
}

.rs-tpl__main {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

</style>