<template>
  <div class="ks-page">
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">漏洞情报库</h2>
      </div>
      <div class="rs-page-head__actions">
        <el-button size="small" type="primary" @click="editingId = null; showAdd = true"><el-icon><Plus /></el-icon> 手动添加</el-button>
        <el-tooltip
          :disabled="nvdReady !== false"
          content="需要先在系统设置里配置 NVD API Key"
          placement="bottom"
        >
          <span>
            <el-button size="small" :disabled="nvdReady === false" @click="fetchNVD" :loading="fetchingNVD">
              从 NVD 同步
            </el-button>
          </span>
        </el-tooltip>
        <el-button size="small" @click="fetchCNVD" :loading="fetchingCNVD">导入 CNVD 样例</el-button>
      </div>
    </div>
    <div v-if="nvdReady === false" class="rs-banner rs-banner--warning rs-mb-12">
      <span class="rs-banner__label">NVD 未配置</span>
      <span class="rs-banner__text">
        「从 NVD 同步」需要 NVD API Key，当前没配置，点了会失败。
      </span>
      <el-button size="small" @click="$router.push('/v2/settings')">去配置</el-button>
    </div>
    <div class="rs-row rs-mb-16">
      <el-input v-model="keyword" placeholder="搜索漏洞..." class="rs-w-320" @keyup.enter="search" />
      <el-select v-model="severity" placeholder="等级" clearable class="rs-w-120" @change="search">
        <el-option value="critical" label="严重" /><el-option value="high" label="高危" /><el-option value="medium" label="中危" />
      </el-select>
      <!-- 来源筛选：NVD 和 CNVD 的条目在列表里长得一样，得能分开看 -->
      <el-select v-model="sourceFilter" placeholder="全部来源" clearable class="rs-w-140" @change="search">
        <el-option value="nvd" label="NVD" />
        <el-option value="cnvd" label="CNVD" />
        <el-option value="manual" label="手动录入" />
      </el-select>
      <el-button type="primary" @click="search">搜索</el-button>
    </div>
    <el-table v-loading="loading" :data="pagedItems" class="rs-w-full">
      <template #empty>
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="keyword ? '没有匹配的漏洞情报' : '情报库还是空的'"
          :description="keyword ? '换个 CVE 编号或关键词试试。' : '手动添加一条，或用上方按钮从公开源同步。这里写的修复建议，会在被动匹配生成漏洞时一并带过去。'"
          :action-text="keyword ? '清空搜索' : '手动添加一条'"
          inline bare
          @retry="search"
          @action="keyword ? (keyword = '', search()) : (showAdd = true)"
        />
      </template>
      <el-table-column prop="title" label="漏洞名称" min-width="240" />
      <el-table-column label="编号" width="150">
        <template #default="{ row }">
          <div class="rs-cell-stack">
            <span class="rs-mono ks-id">{{ row.cve_id || '无 CVE 编号' }}</span>
            <span v-if="row.cnvd_id" class="rs-mono rs-cell-sub">{{ row.cnvd_id }}</span>
            <span v-else class="rs-cell-sub">无 CNVD 编号</span>
          </div>
        </template>
      </el-table-column>
      <el-table-column prop="severity" label="等级" width="90"><template #default="{ row }"><span class="severity-badge" :class="row.severity">{{ severityLabel(row.severity) }}</span></template></el-table-column>
      <el-table-column prop="affected_software" label="影响软件" width="120" />
      <el-table-column prop="weapon_stage" label="武器化" width="96">
        <template #default="{ row }">
          <span class="rs-tag" :class="weaponTone(row.weapon_stage)">
            {{ weaponLabel[row.weapon_stage] || row.weapon_stage || '—' }}
          </span>
        </template>
      </el-table-column>
      <el-table-column label="来源" width="84">
        <template #default="{ row }">
          <span class="rs-tag" :class="sourceMeta(row.source).tone">{{ sourceMeta(row.source).label }}</span>
        </template>
      </el-table-column>
      <el-table-column label="" width="110" fixed="right">
        <template #default="{ row }">
          <div class="rs-btn-row">
            <el-button size="small" text @click.stop="openDetail(row)">详情</el-button>
            <el-button v-if="canEdit" size="small" text @click.stop="openEdit(row)">编辑</el-button>
            <el-button v-if="canEdit" size="small" text type="danger" @click.stop="removeKnowledge(row)">删除</el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>
    <p v-if="totalCount > items.length" class="rs-hint rs-mt-8">
      共 {{ totalCount }} 条，当前显示前 {{ items.length }} 条 —— 用搜索或来源筛选收窄范围。
    </p>
    <el-pagination v-if="items.length > pageSize" :current-page="currentPage" :page-size="pageSize" :total="items.length" @current-change="currentPage = $event" layout="prev, pager, next, total" class="rs-mt-12 pager-end" />

    <!-- Add Vuln Dialog -->
    <el-dialog v-model="showAdd" :title="editingId ? '编辑漏洞情报' : '手动添加漏洞情报'" width="560px">
      <div v-if="editingSource && editingSource !== 'manual'" class="rs-banner rs-banner--info rs-mb-12">
        <span class="rs-banner__label">来自 {{ sourceMeta(editingSource).label }}</span>
        <span class="rs-banner__text">
          编号、等级、CVSS 以外都是本地字段。同步源不提供修复建议和中文描述，
          这里主要是给团队补这两样 —— 补完，被动匹配生成的漏洞会直接带上。
        </span>
      </div>
      <el-form :model="addForm" label-width="100px">
        <el-form-item label="漏洞名称" required><el-input v-model="addForm.title" /></el-form-item>
        <el-form-item label="CVE ID">
          <el-input v-model="addForm.cve_id" placeholder="CVE-2025-XXXX" :disabled="editingSource === 'nvd'" />
        </el-form-item>
        <el-form-item label="CNVD ID"><el-input v-model="addForm.cnvd_id" placeholder="CNVD-2025-XXXX" /></el-form-item>
        <el-form-item label="严重程度">
          <el-select v-model="addForm.severity">
            <el-option value="critical" label="严重" /><el-option value="high" label="高危" />
            <el-option value="medium" label="中危" /><el-option value="low" label="低危" />
          </el-select>
        </el-form-item>
        <el-form-item label="影响软件"><el-input v-model="addForm.affected_software" /></el-form-item>
        <el-form-item label="影响厂商"><el-input v-model="addForm.affected_vendor" /></el-form-item>
        <el-form-item label="影响版本"><el-input v-model="addForm.affected_versions" placeholder="如: <= 10.58.2" /></el-form-item>
        <el-form-item label="漏洞类型">
          <el-select v-model="addForm.vuln_type">
            <el-option v-for="t in ['sqli','xss','rce','ssrf','lfi','xxe','auth_bypass','info_leak','deserialization','file_upload']" :key="t" :value="t" :label="t" />
          </el-select>
        </el-form-item>
        <el-form-item label="武器化阶段">
          <el-select v-model="addForm.weapon_stage">
            <el-option value="disclosed" label="已披露" /><el-option value="poc_available" label="有PoC" />
            <el-option value="exp_available" label="有EXP" /><el-option value="in_the_wild" label="在野利用" />
          </el-select>
        </el-form-item>
        <el-form-item label="描述"><el-input v-model="addForm.description" type="textarea" :rows="3" /></el-form-item>
        <el-form-item label="修复建议"><el-input v-model="addForm.solution" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showAdd = false">取消</el-button>
        <el-button type="primary" @click="saveKnowledge">保存</el-button>
      </template>
    </el-dialog>
  </div>

    <el-drawer v-model="showDetail" :title="detailItem?.title || '漏洞情报'" size="560px">
      <div v-if="detailItem" class="kd">
        <div class="kd__head">
          <span class="rs-sev" :class="detailItem.severity">{{ severityLabel(detailItem.severity) }}</span>
          <span class="rs-tag" :class="sourceMeta(detailItem.source).tone">{{ sourceMeta(detailItem.source).label }}</span>
          <span v-if="detailItem.cvss_score" class="rs-mono kd__cve">CVSS {{ detailItem.cvss_score }}</span>
        </div>
        <div class="rs-fact-grid rs-mt-12 rs-mb-12">
          <div class="rs-fact"><span class="rs-fact__label">CVE</span><span class="rs-fact__value rs-mono">{{ detailItem.cve_id || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">CNVD</span><span class="rs-fact__value rs-mono">{{ detailItem.cnvd_id || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">影响厂商</span><span class="rs-fact__value">{{ detailItem.affected_vendor || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">影响软件</span><span class="rs-fact__value">{{ detailItem.affected_software || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">影响版本</span><span class="rs-fact__value">{{ detailItem.affected_versions || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">漏洞类型</span><span class="rs-fact__value">{{ detailItem.vuln_type || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">武器化程度</span><span class="rs-fact__value">{{ weaponLabel[detailItem.weapon_stage] || detailItem.weapon_stage || '—' }}</span></div>
          <div class="rs-fact"><span class="rs-fact__label">收录时间</span><span class="rs-fact__value rs-mono">{{ (detailItem.published_at || detailItem.created_at || '').slice(0, 10) || '—' }}</span></div>
        </div>
        <h3 class="rs-section__title rs-mb-8">描述</h3>
        <pre class="rs-code">{{ detailItem.description || '这条情报没有描述' }}</pre>
        <el-button v-if="canEdit" size="small" class="rs-mt-12" @click="openEdit(detailItem)">编辑这条情报</el-button>
        <template v-if="detailItem.solution">
          <h3 class="rs-section__title rs-mt-12 rs-mb-8">修复建议</h3>
          <pre class="rs-code">{{ detailItem.solution }}</pre>
        </template>
        <p v-else class="rs-hint rs-mt-12">
          这条情报没有修复建议。被动匹配生成漏洞时会复制这里的建议，空着的话漏洞和报告里也会空着
          —— NVD 本身只提供描述与 CVSS，建议按漏洞类型自行补写。
        </p>
        <template v-if="(detailItem.references || []).length">
          <h3 class="rs-section__title rs-mt-12 rs-mb-8">参考链接（{{ detailItem.references.length }}）</h3>
          <ul class="ks-refs">
            <li v-for="(u, i) in detailItem.references.slice(0, 8)" :key="i">
              <a :href="u" target="_blank" rel="noopener noreferrer" class="rs-link">{{ u }}</a>
            </li>
          </ul>
        </template>
        <template v-if="(detailItem.tags || []).length">
          <h3 class="rs-section__title rs-mt-12 rs-mb-8">标签</h3>
          <div class="ks-tags">
            <span v-for="tg in detailItem.tags" :key="tg" class="rs-tag">{{ tg }}</span>
          </div>
        </template>
        <template v-if="(detailItem.pocs || []).length">
          <h3 class="rs-section__title rs-mt-12 rs-mb-8">PoC（{{ detailItem.pocs.length }}）</h3>
          <ul class="ks-pocs">
            <li v-for="p in detailItem.pocs" :key="p.id">
              <span class="rs-mono">{{ p.name }}</span>
              <span class="rs-cell-sub">{{ p.poc_type || '' }} {{ p.verified ? '· 已验证' : '' }}</span>
            </li>
          </ul>
        </template>
      </div>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { severityLabel } from '../constants/labels'
import { ElMessage, ElMessageBox } from 'element-plus'
import api from '../stores/api'


const keyword = ref(''); const severity = ref(''); const items = ref([])
const loading = ref(true)
const loadError = ref('')
const fetchingNVD = ref(false); const fetchingCNVD = ref(false)
const pageSize = ref(20); const currentPage = ref(1)
const showAdd = ref(false)
const showDetail = ref(false)
const detailItem = ref(null)
const sourceFilter = ref('')

// 角色从 token 里读（和顶栏头像取用户名是同一套做法）。
// 后端只允许 admin/leader 改情报，界面上就不该给其他人看到编辑按钮 ——
// 点了必然 403，那是设计问题不是权限问题。
const role = computed(() => {
  try {
    const token = localStorage.getItem('token')
    if (!token) return ''
    return JSON.parse(atob(token.split('.')[1])).role || ''
  } catch { return '' }
})
const canEdit = computed(() => ['admin', 'leader'].includes(role.value))
const totalCount = ref(0)
const nvdReady = ref(null)

const weaponLabel = { disclosed: '已披露', poc_available: '有 PoC', exp_available: '有 EXP', in_the_wild: '在野利用', mass_exploitation: '大规模利用' }

function sourceMeta(source) {
  if (source === 'nvd') return { label: 'NVD', tone: 'is-accent' }
  if (source === 'cnvd') return { label: 'CNVD', tone: 'is-warning' }
  if (source === 'cnvd_import') return { label: 'CNVD', tone: 'is-warning' }
  // 内置样例必须一眼能认出来，否则会被当成真实情报写进报告
  if (source === 'cnvd_sample') return { label: 'CNVD 样例', tone: 'is-danger' }
  return { label: '手动', tone: '' }
}

function weaponTone(stage) {
  if (stage === 'in_the_wild' || stage === 'mass_exploitation' || stage === 'exp_available') return 'is-danger'
  if (stage === 'poc_available') return 'is-warning'
  return ''
}

/** 详情走单条接口，列表里的字段可能被裁剪过 */
const openDetail = async (row) => {
  detailItem.value = row
  showDetail.value = true
  try {
    const detail = await api.get(`/knowledge/${row.id}`)
    // 合并而不是替换：单条接口少了哪个字段，列表里的值还在，
    // 之前直接替换导致编号/厂商/软件三行全是「—」。
    detailItem.value = { ...row, ...detail }
  } catch (e) {
    // 单条接口拿不到就用列表行数据，不打断阅读
  }
}

const removeKnowledge = async (row) => {
  try {
    await ElMessageBox.confirm(
      `将从情报库删除「${row.title}」。已经在漏洞里引用过它的条目不受影响。`,
      '删除情报',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' },
    )
  } catch { return }
  try {
    await api.delete(`/knowledge/${row.id}`)
    ElMessage.success('情报已删除')
    await search()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '删除失败')
  }
}
const addForm = ref({ title: '', cve_id: '', cnvd_id: '', severity: 'high', affected_software: '', affected_vendor: '', affected_versions: '', vuln_type: 'rce', weapon_stage: 'disclosed', description: '', solution: '' })

const pagedItems = computed(() => {
  const start = (currentPage.value - 1) * pageSize.value
  return items.value.slice(start, start + pageSize.value)
})

const search = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const res = await api.get('/knowledge', {
      params: {
        keyword: keyword.value || undefined,
        severity: severity.value || undefined,
        source: sourceFilter.value || undefined,
        limit: 200,
      },
    })
    items.value = res.items || []
    totalCount.value = res.total || items.value.length
    currentPage.value = 1
  } catch (e) {
    loadError.value = e.response?.data?.detail || e.message || '搜索失败'
  } finally {
    loading.value = false
  }
}

const editingId = ref(null)
const editingSource = ref('')

const openEdit = (row) => {
  editingId.value = row.id
  editingSource.value = row.source || 'manual'
  addForm.value = {
    title: row.title || '',
    cve_id: row.cve_id || '',
    cnvd_id: row.cnvd_id || '',
    severity: row.severity || 'high',
    affected_software: row.affected_software || '',
    affected_vendor: row.affected_vendor || '',
    affected_versions: row.affected_versions || '',
    vuln_type: row.vuln_type || 'rce',
    weapon_stage: row.weapon_stage || 'disclosed',
    description: row.description || '',
    solution: row.solution || '',
  }
  showDetail.value = false
  showAdd.value = true
}

const saveKnowledge = async () => {
  if (!addForm.value.title) { ElMessage.warning('请输入漏洞名称'); return }
  try {
    if (editingId.value) {
      await api.put(`/knowledge/${editingId.value}`, addForm.value)
      ElMessage.success('情报已更新')
    } else {
      await api.post('/knowledge', addForm.value)
      ElMessage.success('漏洞情报已添加')
    }
    showAdd.value = false
    editingId.value = null
    addForm.value = { title: '', cve_id: '', cnvd_id: '', severity: 'high', affected_software: '', affected_vendor: '', affected_versions: '', vuln_type: 'rce', weapon_stage: 'disclosed', description: '', solution: '' }
    await search()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || (editingId.value ? '保存失败' : '添加失败'))
  }
}

const addKnowledge = async () => {
  if (!addForm.value.title) { ElMessage.warning('请输入漏洞名称'); return }
  try {
    await api.post('/knowledge', addForm.value)
    showAdd.value = false
    ElMessage.success('漏洞情报已添加')
    addForm.value = { title: '', cve_id: '', cnvd_id: '', severity: 'high', affected_software: '', affected_vendor: '', affected_versions: '', vuln_type: 'rce', weapon_stage: 'disclosed', description: '', solution: '' }
    await search()
  } catch (e) { ElMessage.error(e.response?.data?.detail || '添加失败') }
}

const fetchNVD = async () => {
  fetchingNVD.value = true
  try {
    const res = await api.post('/knowledge/fetch-nvd')
    ElMessage.success(res.message || 'NVD 同步任务已提交，稍后刷新查看')
    // 点完把列表切到 NVD：否则页面看起来没反应（任务在后台跑，当前列表可能还停在别的来源）
    sourceFilter.value = 'nvd'
    await search()
    await search()
  } catch (e) { ElMessage.error(e.response?.data?.detail || 'NVD 抓取失败') }
  finally { fetchingNVD.value = false }
}

const fetchCNVD = async () => {
  fetchingCNVD.value = true
  try {
    const res = await api.post('/knowledge/fetch-cnvd')
    // CNVD 没有公开接口，后端会明确说这次导入的是什么
    ElMessage.warning(res.message || 'CNVD 样例已导入')
    // 导完直接切到 CNVD 来源：不然列表里全是 NVD 的行，用户会以为没导进来
    sourceFilter.value = 'cnvd'
    await search()
    await search()
  } catch (e) { ElMessage.error('CNVD 抓取失败') }
  finally { fetchingCNVD.value = false }
}

onMounted(async () => {
  await search()
  // 管理员能读到系统配置就用它判断 NVD 按钮是否可用；非管理员保持未知，失败时再提示
  try {
    const cfg = await api.get('/auth/settings/system')
    nvdReady.value = !!cfg.has_nvd_key
  } catch { /* 403：没有权限读配置，保持未知 */ }
})
</script>


<style scoped>
.kd { display: flex; flex-direction: column; }
.ks-id { font-size: var(--rs-fs-meta); }

.ks-refs {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  margin: 0;
  padding-left: var(--rs-space-20);
  font-size: var(--rs-fs-meta);
  word-break: break-all;
}

.ks-tags { display: flex; flex-wrap: wrap; gap: var(--rs-space-4); }

.ks-pocs {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
  margin: 0;
  padding-left: var(--rs-space-20);
  font-size: var(--rs-fs-meta);
}

.kd__head { display: flex; align-items: center; gap: var(--rs-space-8); flex-wrap: wrap; }
.kd__cve { font-size: var(--rs-fs-meta); color: var(--rs-text-secondary); }
</style>
