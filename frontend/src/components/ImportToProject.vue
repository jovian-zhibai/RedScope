<template>
  <span class="import-wrap">
    <el-button size="small" :type="type" :plain="plain" @click="open">导入为漏洞</el-button>

    <el-dialog v-model="visible" title="导入为漏洞" width="460px">
      <div v-if="!projects.length" class="sub" style="margin-bottom: 12px">
        还没有项目，先去「项目」页建一个。
      </div>
      <el-select v-model="pid" placeholder="选择项目" style="width: 100%" @change="loadSources">
        <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
      </el-select>
      <div class="sub" style="margin-top: 10px">
        会按 {{ sourceName }} 的粒度生成条目（同一结果重复导入自动去重）。
      </div>
      <div v-if="supportedSources.length" class="sub" style="margin-top: 8px">
        也支持直接导入：
        <span v-for="(sname, i) in supportedSources" :key="i" class="rs-engine-tag" style="margin-right: 4px">{{ sname }}</span>
      </div>
      <template #footer>
        <el-button @click="visible = false">取消</el-button>
        <el-button type="primary" :loading="running" :disabled="!pid" @click="doImport">导入</el-button>
      </template>
    </el-dialog>
  </span>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'

const props = defineProps({
  source: { type: String, required: true },     // ai_scan / log_analysis / api_diff / mobile_scan / cicd
  payload: { type: [Object, Function], required: true },
  selected: { type: Array, default: null },
  type: { type: String, default: 'primary' },
  plain: { type: Boolean, default: true },
})

const SOURCE_NAME = {
  ai_scan: 'AI 暴露面', log_analysis: '日志分析', api_diff: 'API 越权',
  mobile_scan: '移动应用', cicd: 'CI/CD',
}
const sourceName = SOURCE_NAME[props.source] || props.source

const visible = ref(false)
const running = ref(false)
const projects = ref([])
const pid = ref(null)

async function open() {
  visible.value = true
  if (!projects.value.length) {
    try {
      const r = await api.get('/projects')
      projects.value = r.items || r || []
    } catch { ElMessage.error('加载项目失败') }
  }
}

async function doImport() {
  const body = typeof props.payload === 'function' ? props.payload() : props.payload
  if (!body || isEmpty(body)) {
    ElMessage.warning('没有可导入的结果')
    return
  }
  running.value = true
  try {
    const res = await api.post(`/projects/${pid.value}/findings/ingest`, {
      source: props.source, payload: body, selected: props.selected,
    })
    if (res.created) {
      ElMessage.success(`已导入 ${res.created} 条` + (res.skipped ? `，跳过重复 ${res.skipped} 条` : ''))
      visible.value = false
    } else {
      ElMessage.info(res.message || '没有新条目（可能都已导入过）')
    }
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '导入失败')
  } finally { running.value = false }
}

function isEmpty(o) {
  if (!o || typeof o !== 'object') return true
  return !Object.values(o).some(v => (Array.isArray(v) ? v.length : v))
}

// 后端支持哪些扫描器格式 —— 让用户知道「还能导什么」
// 该接口按项目查询，所以选定项目后才知道能导什么
const supportedSources = ref([])
const loadSources = async () => {
  if (!pid.value) { supportedSources.value = []; return }
  try {
    const res = await api.get(`/projects/${pid.value}/findings/ingest/sources`)
    const list = res.items || res.sources || (Array.isArray(res) ? res : [])
    supportedSources.value = list
      .map((x) => (typeof x === 'string' ? x : x.name || x.label || x.key))
      .filter(Boolean)
  } catch (e) { supportedSources.value = [] }
}

</script>

<style scoped>
.import-wrap { display: inline-block; }
.sub { color: var(--rs-text-secondary); font-size: 13px; }
</style>