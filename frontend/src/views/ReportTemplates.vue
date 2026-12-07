<template>
  <div class="rt-page">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">报告模板</h2>
        <p class="rs-page-head__desc">
          同一家公司出的报告应该长得一致。模板定义章节顺序、封面和样式，生成报告时直接套用。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button size="small" @click="load">刷新</el-button>
        <el-button type="primary" size="small" @click="openCreate">新建模板</el-button>
      </div>
    </div>

    <el-alert v-if="error" type="error" :closable="false" :title="error" show-icon class="rs-mb-12" />

    <el-table :data="templates" :key="tableKey" row-key="id" v-loading="loading" class="rs-w-full">
      <el-table-column prop="name" label="模板名称" :min-width="isCompact ? 160 : 200">
        <template #default="{ row }">
          {{ row.name }}
          <el-tag v-if="row.is_builtin" size="small" type="info" class="rs-ml-8">内置</el-tag>
        </template>
      </el-table-column>
      <el-table-column v-if="!isCompact" prop="report_type" label="类型" width="100" />
      <el-table-column v-if="!isCompact" label="章节" width="90">
        <template #default="{ row }">
          {{ (row.sections || []).filter(s => s.enabled !== false).length }} 个
        </template>
      </el-table-column>
      <el-table-column v-if="!isCompact" prop="description" label="说明" min-width="260" show-overflow-tooltip />
      <el-table-column label="操作" :width="isCompact ? 132 : 230">
        <template #default="{ row }">
          <el-button size="small" @click="openEdit(row)">查看/编辑</el-button>
          <el-button size="small" @click="duplicate(row)">复制</el-button>
          <el-button v-if="!row.is_builtin" size="small" type="danger" @click="remove(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="editing ? '编辑模板' : '新建模板'" width="720px" top="6vh">
      <el-form label-width="90px">
        <el-form-item label="名称">
          <el-input v-model="form.name" placeholder="如：XX 银行标准渗透报告" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="form.report_type" class="rs-w-200">
            <el-option value="pentest" label="渗透测试" />
            <el-option value="retest" label="复测报告" />
            <el-option value="quick" label="快速交付" />
          </el-select>
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="form.description" type="textarea" :rows="2" placeholder="这份模板适用于什么场景" />
        </el-form-item>

        <el-divider content-position="left">封面</el-divider>
        <el-form-item label="公司名">
          <el-input v-model="form.cover_config.company" placeholder="出现在封面，如：XX 安全服务有限公司" />
        </el-form-item>
        <el-form-item label="Logo">
          <div class="rt-logo-row">
            <img v-if="form.cover_config.logo_path" :src="logoSrc" alt="logo"
                 class="rt-logo-preview" />
            <el-upload
              :show-file-list="false"
              :http-request="uploadLogo"
              accept=".png,.jpg,.jpeg"
            >
              <el-button size="small">{{ form.cover_config.logo_path ? '替换' : '上传' }}</el-button>
            </el-upload>
            <span class="rt-hint">png/jpg，200KB 内，出现在封面顶部</span>
          </div>
        </el-form-item>
        <el-form-item label="保密声明">
          <el-input v-model="form.cover_config.confidential_text" placeholder="机密文件 - 仅限授权人员查阅" />
        </el-form-item>
        <el-form-item label="主色调">
          <el-input v-model="form.style_config.primary_color" placeholder="F85149" class="rs-w-160" />
          <span class="rt-hint">六位十六进制，不用 #</span>
        </el-form-item>

        <el-divider content-position="left">章节（勾选启用，拖动调整顺序）</el-divider>
        <div class="rt-sections">
          <div v-for="(sec, i) in form.sections" :key="sec.key" class="rt-sec-row">
            <el-checkbox v-model="sec.enabled" />
            <span class="rt-sec-title">{{ sec.title }}</span>
            <span class="rt-sec-key">{{ sec.key }}</span>
            <div class="rt-sec-btns">
              <el-button size="small" text :disabled="i === 0" @click="move(i, -1)">↑</el-button>
              <el-button size="small" text :disabled="i === form.sections.length - 1" @click="move(i, 1)">↓</el-button>
            </div>
          </div>
        </div>
      </el-form>
      <template #footer>
        <el-button @click="dialog = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import api from '../stores/api.js'
import { useCompact } from '../composables/useCompact.js'

// 手机上表格少列：只留模板名 + 操作
const { isCompact, isNarrow } = useCompact()

const templates = ref([])
const catalog = ref([])
const loading = ref(false)
const saving = ref(false)
const dialog = ref(false)
const editing = ref(null)
const error = ref('')
const tableKey = ref(0)

const form = reactive({
  name: '',
  description: '',
  report_type: 'pentest',
  sections: [],
  cover_config: { company: '', confidential_text: '机密文件 - 仅限授权人员查阅' },
  style_config: { font: '微软雅黑', font_size: 10, primary_color: 'F85149' },
})

async function load() {
  loading.value = true
  error.value = ''
  try {
    const res = await api.get('/report-templates')
    templates.value = res.items || []
    tableKey.value++
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '加载模板失败'
  } finally {
    loading.value = false
  }
}

async function loadCatalog() {
  try {
    const res = await api.get('/report-templates/catalog')
    catalog.value = res.items || []
  } catch (e) {
    // 目录拉不到时用兜底，保证弹窗能打开
    catalog.value = []
  }
}

function resetForm(src) {
  form.name = src?.name || ''
  form.description = src?.description || ''
  form.report_type = src?.report_type || 'pentest'
  form.cover_config = { company: '', confidential_text: '机密文件 - 仅限授权人员查阅', logo_path: '', ...(src?.cover_config || {}) }
  logoSrc.value = ''
  form.style_config = { font: '微软雅黑', font_size: 10, primary_color: 'F85149', ...(src?.style_config || {}) }

  const existing = src?.sections || []
  if (existing.length) {
    form.sections = existing.map((s) => ({ ...s }))
  } else {
    form.sections = catalog.value.map((c) => ({ key: c.key, title: c.title, enabled: true }))
  }
}

function openCreate() {
  editing.value = null
  resetForm(null)
  dialog.value = true
}

async function openEdit(row) {
  // 列表里可能只有摘要，完整模板（章节配置）要单独取 —— 否则编辑会丢章节
  try {
    const full = await api.get(`/report-templates/${row.id}`)
    row = { ...row, ...full }
  } catch (e) { /* 取不到就用列表数据 */ }
  editing.value = row
  resetForm(row)
  dialog.value = true
}

function move(i, delta) {
  const j = i + delta
  if (j < 0 || j >= form.sections.length) return
  const arr = form.sections
  ;[arr[i], arr[j]] = [arr[j], arr[i]]
}

async function save() {
  if (!form.name.trim()) {
    ElMessage.warning('请填写模板名称')
    return
  }
  saving.value = true
  try {
    const payload = {
      name: form.name.trim(),
      description: form.description,
      report_type: form.report_type,
      sections: form.sections.map((s) => ({ key: s.key, title: s.title, enabled: !!s.enabled })),
      cover_config: form.cover_config,
      style_config: form.style_config,
    }
    if (editing.value) {
      await api.put(`/report-templates/${editing.value.id}`, payload)
      ElMessage.success('已保存')
    } else {
      await api.post('/report-templates', payload)
      ElMessage.success('已创建')
    }
    dialog.value = false
    await load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '保存失败')
  } finally {
    saving.value = false
  }
}

async function duplicate(row) {
  try {
    await api.post(`/report-templates/${row.id}/duplicate`)
    ElMessage.success('已复制')
    await load()
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '复制失败')
  }
}

async function remove(row) {
  try {
    await ElMessageBox.confirm(`确定删除「${row.name}」？`, '确认', { type: 'warning' })
    await api.delete(`/report-templates/${row.id}`)
    ElMessage.success('已删除')
    await load()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(e?.response?.data?.detail || '删除失败')
  }
}

// logo 预览：后端返回的是容器内绝对路径，浏览器访问不了，
// 这里只用来判断"有没有传过"，预览走 <img> 的原始路径不现实，
// 所以预览直接用本地选择的对象 URL 更靠得住。
const logoSrc = ref('')

async function uploadLogo(opt) {
  const file = opt.file
  if (file.size > 200 * 1024) {
    ElMessage.error('logo 不能超过 200KB')
    return
  }
  const fd = new FormData()
  fd.append('file', file)
  try {
    const res = await api.post('/report-templates/upload-logo', fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
    form.cover_config.logo_path = res.logo_path
    logoSrc.value = URL.createObjectURL(file)
    ElMessage.success('logo 已上传')
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '上传失败')
  }
}

onMounted(async () => {
  await loadCatalog()
  await load()
})
</script>

<style scoped>
.rt-logo-row { display: flex; align-items: center; gap: var(--rs-space-8); }
.rt-logo-preview {
  height: 36px;
  padding: 2px;
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-1);
}

.rt-page { padding: 4px; }
.rt-head { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 14px; }
.rt-title { margin: 0; font-size: 16px; font-weight: 700; }
.rt-sub { margin: 4px 0 0; font-size: 12px; color: var(--rs-text-secondary, var(--rs-text-secondary)); }
.rt-actions { display: flex; gap: 8px; }
.rt-hint { margin-left: 10px; font-size: 11px; color: var(--rs-text-secondary, var(--rs-text-secondary)); }

.rt-sections { border: 1px solid var(--rs-border, var(--rs-border-subtle)); border-radius: 6px; padding: 8px; }
.rt-sec-row { display: flex; align-items: center; gap: 10px; padding: 6px 4px; }
.rt-sec-row + .rt-sec-row { border-top: 1px dashed var(--rs-border, var(--rs-border-subtle)); }
.rt-sec-title { flex: 1; font-size: 13px; }
.rt-sec-key { font-size: 11px; color: var(--rs-text-secondary, var(--rs-text-secondary)); font-family: var(--rs2-mono, monospace); }
.rt-sec-btns { display: flex; }
</style>
