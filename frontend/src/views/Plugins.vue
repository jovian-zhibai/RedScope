<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">工具管理</h2>
      </div>
      <div class="rs-page-head__actions">
        <el-select v-model="filterCategory" placeholder="分类筛选" clearable size="small" class="rs-w-140">
          <el-option v-for="c in categoryOptions" :key="c.value" :value="c.value" :label="c.label" />
        </el-select>
        <el-button size="small" @click="exportPlugins"><el-icon><Download /></el-icon> 导出</el-button>
        <el-button size="small" @click="triggerImport"><el-icon><Upload /></el-icon> 导入</el-button>
        <input ref="importFileRef" type="file" accept=".json" class="pg-file" @change="importPlugins" />
        <el-button size="small" @click="showAdd = true"><el-icon><Plus /></el-icon> 添加自定义工具</el-button>
        <el-button type="primary" size="small" @click="reloadPlugins"><el-icon><Refresh /></el-icon> 重新加载</el-button>
      </div>
    </div>
    <el-table v-loading="loading" :data="filteredPlugins" class="rs-w-full">
      <template #empty>
        <div v-if="loading" class="h-160" />
        <RsState
          v-else
          :state="loadError ? 'error' : 'empty'"
          :error="loadError"
          :title="filterCategory ? '这个分类下没有工具' : '没有注册任何工具'"
          :description="filterCategory ? '切回「全部」看看，或去「添加自定义工具」注册一个。' : '工具引擎是扫描的执行者。默认会预装一批，如果这里空了，检查服务端 plugins 目录与数据库初始化。'"
          :action-text="filterCategory ? '清空筛选' : '添加自定义工具'"
          inline bare
          @retry="load"
          @action="filterCategory ? (filterCategory = '') : (showAdd = true)"
        />
      </template>
      <el-table-column prop="display_name" label="工具名称" width="150" />
      <el-table-column v-if="!isCompact" prop="version" label="版本" width="100" />
      <el-table-column v-if="!isCompact" prop="description" label="描述" min-width="250" />
      <el-table-column v-if="!isNarrow" prop="category" label="分类" width="100">
        <template #default="{ row }">
          <el-tag size="small">{{ {recon:'侦察',vuln_scan:'漏扫',brute:'爆破',fuzz:'模糊',crawl:'爬虫',custom:'自定义'}[row.category] || row.category }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column v-if="!isCompact" prop="docker_image" label="Docker镜像" width="250" />
      <el-table-column v-if="!isCompact" prop="proxy_supported" label="代理" width="90">
        <template #default="{ row }">
          <span class="rs-status" :class="row.proxy_supported ? 'done' : 'skipped'">{{ row.proxy_supported ? '支持' : '不支持' }}</span>
        </template>
      </el-table-column>
      <el-table-column label="启用" width="80">
        <template #default="{ row }">
          <el-switch :model-value="row.is_enabled !== false" @change="togglePlugin(row)" size="small" />
        </template>
      </el-table-column>
    </el-table>

    <!-- Add Custom Tool Dialog -->
    <el-dialog v-model="showAdd" title="添加自定义工具" width="640px">
      <el-form :model="toolForm" label-width="100px">
        <el-form-item label="工具名称" required><el-input v-model="toolForm.name" placeholder="如 my-scanner (英文,无空格)" /></el-form-item>
        <el-form-item label="显示名称" required><el-input v-model="toolForm.display_name" placeholder="如 我的扫描器" /></el-form-item>
        <el-form-item label="描述"><el-input v-model="toolForm.description" /></el-form-item>
        <el-form-item label="分类">
          <el-select v-model="toolForm.category">
            <el-option value="recon" label="侦察" /><el-option value="vuln_scan" label="漏扫" />
            <el-option value="brute" label="爆破" /><el-option value="fuzz" label="模糊测试" />
            <el-option value="custom" label="自定义" />
          </el-select>
        </el-form-item>
        <el-form-item label="运行模式">
          <el-radio-group v-model="toolForm.run_mode">
            <el-radio value="docker">Docker 容器</el-radio>
            <el-radio value="local">本地命令</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="toolForm.run_mode === 'docker'" label="Docker 镜像"><el-input v-model="toolForm.docker_image" placeholder="如 my-tool:latest" /></el-form-item>
        <el-form-item v-if="toolForm.run_mode === 'local'" label="本地路径">
          <el-input v-model="toolForm.local_binary" placeholder="如 /usr/local/bin/my-tool 或 python3 /opt/scripts/scan.py" />
          <div class="rs-note rs-note--sm rs-mt-4">支持: 二进制、Python脚本、Shell脚本</div>
        </el-form-item>
        <el-form-item label="执行命令" required>
          <el-input v-model="toolForm.command" placeholder="如 my-tool scan {target} -o /output/result.json" />
          <div class="rs-note rs-note--sm rs-mt-4">可用变量: {target} {url} {domain} {extra_args}</div>
        </el-form-item>
        <el-form-item label="输出格式">
          <el-select v-model="toolForm.output_format">
            <el-option value="json" /><el-option value="xml" /><el-option value="text" /><el-option value="csv" />
          </el-select>
        </el-form-item>
        <el-form-item label="输出路径"><el-input v-model="toolForm.output_path" placeholder="/output/result.json" /></el-form-item>
        <el-form-item label="支持代理"><el-switch v-model="toolForm.proxy_supported" /></el-form-item>
        <el-form-item v-if="toolForm.proxy_supported" label="代理参数"><el-input v-model="toolForm.proxy_flag" placeholder="如 --proxy {proxy_url}" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showAdd = false">取消</el-button>
        <el-button type="primary" @click="addTool" :loading="adding">添加工具</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import { useCompact } from '../composables/useCompact'
import { RsState } from '../components/ui'

// 手机上只留工具名 + 启用开关
const { isCompact, isNarrow } = useCompact()

const plugins = ref([])
const filterCategory = ref('')
const filteredPlugins = computed(() => {
  if (!filterCategory.value) return plugins.value
  return plugins.value.filter(p => p.category === filterCategory.value)
})
const showAdd = ref(false)
const adding = ref(false)
const toolForm = ref({
  name: '', display_name: '', description: '', category: 'custom',
  run_mode: 'docker', docker_image: '', local_binary: '',
  command: '', output_format: 'json', output_path: '/output/result.json',
  proxy_supported: false, proxy_flag: '',
})

const loading = ref(true)
// 分类从后端拿，别在前端写死一份会过期的清单
const categoryOptions = ref([
  { value: 'recon', label: '侦察' },
  { value: 'vuln_scan', label: '漏扫' },
  { value: 'brute', label: '爆破' },
  { value: 'fuzz', label: '模糊' },
  { value: 'custom', label: '自定义' },
])
const loadError = ref('')

const loadCategories = async () => {
  try {
    const res = await api.get('/plugins/categories')
    const list = res.items || res.categories || (Array.isArray(res) ? res : [])
    if (list.length) {
      categoryOptions.value = list.map((c) =>
        typeof c === 'string'
          ? { value: c, label: { recon: '侦察', vuln_scan: '漏扫', brute: '爆破', fuzz: '模糊', crawl: '爬虫', custom: '自定义' }[c] || c }
          : { value: c.value || c.key || c.name, label: c.label || c.name || c.value },
      )
    }
  } catch (e) { /* 拿不到就用手里的默认值，不影响主流程 */ }
}

const load = async () => {
  loading.value = true
  loadError.value = ''
  try {
    const res = await api.get('/plugins')
    plugins.value = res.items || []
  } catch (e) {
    loadError.value = e.response?.data?.detail || e.message || '加载工具列表失败'
  } finally {
    loading.value = false
  }
}
const reloadPlugins = async () => { const res = await api.post('/plugins/reload'); ElMessage.success(`已加载 ${res.count} 个插件`); await load() }

const importFileRef = ref(null)
const triggerImport = () => { importFileRef.value?.click() }

const exportPlugins = async () => {
  try {
    const res = await api.get('/plugins/export')
    const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.href = url; a.download = `redscope-plugins-${new Date().toISOString().slice(0,10)}.json`; a.click()
    URL.revokeObjectURL(url)
    ElMessage.success(`已导出 ${res.count} 个自定义工具`)
  } catch (e) { ElMessage.error('导出失败') }
}

const importPlugins = async (event) => {
  const file = event.target.files?.[0]
  if (!file) return
  try {
    const text = await file.text()
    const data = JSON.parse(text)
    const res = await api.post('/plugins/import', data)
    ElMessage.success(`导入完成: ${res.imported.length} 个成功${res.skipped.length ? ', ' + res.skipped.length + ' 个跳过' : ''}`)
    await load()
  } catch (e) { ElMessage.error('导入失败，请检查文件格式') }
  event.target.value = ''
}
const togglePlugin = async (row) => {
  // 传 enabled 而不是让后端翻转：连续点两次、或者请求重试时会翻回去。
  const name = row.display_name || row.name
  const next = row.is_enabled === false   // 当前是关 → 这次要开
  const verb = next ? '启用' : '禁用'
  try {
    await api.put(`/plugins/${row.id || row.name}/toggle`, { enabled: next })
    ElMessage.success(`${name} 已${verb}`)
    await load()
  } catch (e) {
    ElMessage.error(`${name} ${verb}失败：${e?.response?.data?.detail || e.message || '未知错误'}`)
  }
}

const addTool = async () => {
  if (!toolForm.value.name || !toolForm.value.command) {
    ElMessage.warning('请填写工具名称和执行命令')
    return
  }
  if (toolForm.value.run_mode === 'docker' && !toolForm.value.docker_image) {
    ElMessage.warning('Docker 模式请填写镜像名称')
    return
  }
  if (toolForm.value.run_mode === 'local' && !toolForm.value.local_binary) {
    ElMessage.warning('本地模式请填写命令路径')
    return
  }
  adding.value = true
  try {
    await api.post('/plugins/custom', toolForm.value)
    showAdd.value = false
    ElMessage.success('工具已添加，正在重新加载...')
    toolForm.value = { name: '', display_name: '', description: '', category: 'custom', docker_image: '', command: '', output_format: 'json', output_path: '/output/result.json', proxy_supported: false, proxy_flag: '' }
    await reloadPlugins()
  } catch (e) { ElMessage.error(e.response?.data?.detail || '添加失败') }
  finally { adding.value = false }
}

onMounted(() => { load(); loadCategories() })
</script>
