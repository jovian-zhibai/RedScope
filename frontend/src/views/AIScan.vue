<template>
  <div class="ai-scan">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">AI 应用暴露面</h2>
        <p class="rs-page-head__desc">Ollama / Langflow / Open WebUI / Qdrant 这类默认无认证的 AI 服务</p>
      </div>
    </div>

    <el-alert
      type="warning" :closable="false" show-icon
      title="仅限已获书面授权的目标"
      description="本功能只发 HTTP GET 做特征识别，不写数据、不执行命令。命中是线索，不是结论。"
      style="margin-bottom: 20px"
    />

    <div class="card" style="padding: 20px">
      <el-form label-width="90px">
        <el-form-item label="目标">
          <el-input
            v-model="targetsText" type="textarea" :rows="5"
            placeholder="每行一个，支持两种写法：&#10;10.0.0.5:11434&#10;10.0.0.6        （不带端口 = 跑全部默认端口）"
          />
        </el-form-item>
        <el-form-item label="并发">
          <el-input-number v-model="concurrency" :min="1" :max="50" />
          <span class="sub">默认端口 {{ defaultPorts.length }} 个</span>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="scanning" @click="runScan">开始探测</el-button>
          <el-button @click="showSignatures = true">查看指纹库（{{ signatures.length }} 条）</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div v-if="result" class="card" style="padding: 20px; margin-top: 16px">
      <div class="summary">
        <span>命中 <b>{{ result.total }}</b> 条</span>
        <el-tag v-if="result.by_level.critical" type="danger" effect="dark">严重 {{ result.by_level.critical }}</el-tag>
        <el-tag v-if="result.by_level.high" type="warning">高危 {{ result.by_level.high }}</el-tag>
        <el-tag v-if="result.by_level.medium" type="info">中危 {{ result.by_level.medium }}</el-tag>
      </div>

      <el-table :data="result.items" style="width: 100%; margin-top: 12px">
        <el-table-column label="级别" width="90">
          <template #default="{ row }">
            <el-tag :type="levelType(row.level)" size="small" effect="dark">{{ row.level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="service" label="服务" width="180" />
        <el-table-column label="地址" width="180">
          <template #default="{ row }">{{ row.host }}:{{ row.port }}</template>
        </el-table-column>
        <el-table-column label="证据" min-width="220">
          <template #default="{ row }">
            <code class="ev">{{ row.evidence }}</code>
          </template>
        </el-table-column>
        <el-table-column label="下一步" width="150">
          <template #default="{ row }">
            <code v-if="row.verify_path" class="ev">{{ row.verify_path }}</code>
            <span v-else class="sub">—</span>
          </template>
        </el-table-column>
      </el-table>

      <div v-if="result.items.length" style="margin-top: 12px">
        <el-button size="small" @click="copyAll">复制为报告表格</el-button>
        <ImportToProject source="ai_scan" :payload="result" />
      </div>
    </div>

    <el-drawer v-model="showSignatures" title="AI 服务指纹库" size="520px">
      <el-table :data="signatures" style="width: 100%">
        <el-table-column prop="name" label="服务" width="160" />
        <el-table-column prop="port" label="端口" width="70" />
        <el-table-column label="级别" width="80">
          <template #default="{ row }">
            <el-tag :type="levelType(row.level)" size="small">{{ row.level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="risk" label="风险" min-width="200" show-overflow-tooltip />
      </el-table>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'

const targetsText = ref('')
const concurrency = ref(20)
const scanning = ref(false)
const result = ref(null)
const signatures = ref([])
const defaultPorts = ref([])
const showSignatures = ref(false)

function levelType(l) {
  return { critical: 'danger', high: 'warning', medium: 'info', low: '' }[l] || ''
}

async function runScan() {
  const targets = targetsText.value.split('\n').map(s => s.trim()).filter(Boolean)
  if (!targets.length) { ElMessage.warning('先填目标'); return }
  scanning.value = true
  result.value = null
  try {
    result.value = await api.post('/tools/ai-scan', { targets, concurrency: concurrency.value })
    if (!result.value.total) ElMessage.info('没命中。可能服务端口改了，或指纹不匹配。')
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '扫描失败')
  } finally { scanning.value = false }
}

function copyAll() {
  const rows = result.value.items.map(r => `| ${r.level} | ${r.service} | ${r.host}:${r.port} | ${r.risk} |`)
  const md = ['| 级别 | 服务 | 地址 | 风险 |', '|---|---|---|---|', ...rows].join('\n')
  navigator.clipboard.writeText(md).then(() => ElMessage.success('已复制'))
}

onMounted(async () => {
  try {
    const res = await api.get('/tools/ai-scan/signatures')
    signatures.value = res.items || []
    defaultPorts.value = res.default_ports || []
  } catch {}
})
</script>

<style scoped>
.ai-scan { max-width: 1100px; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint, .sub { color: var(--rs-text-secondary); font-size: 13px; margin-left: 8px; }
.summary { display: flex; align-items: center; gap: 12px; font-size: 14px; }
.ev { font-family: ui-monospace, monospace; font-size: 12px; color: var(--rs-text-secondary); }
</style>