<template>
  <div class="ai-scan">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">AI 应用暴露面</h2>
        <p class="rs-page-head__desc">
          Ollama / Langflow / Open WebUI / Qdrant / vLLM 这类默认无认证的 AI 服务。
          传统资产测绘的指纹库还没收录它们，所以单独探一轮。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="showSignatures = true">指纹库（{{ signatures.length }} 条）</el-button>
      </div>
    </div>

    <div class="rs-tool-grid">
      <section class="rs-tool-pane">
        <div class="rs-tool-pane__head">
          <h3 class="rs-tool-pane__title">探测目标</h3>
          <p class="rs-tool-pane__hint">
            仅限已获书面授权的目标。只发 HTTP GET 做特征识别，不写数据、不执行命令；命中是线索，不是结论。
          </p>
        </div>

        <el-form label-position="top">
          <el-form-item label="目标列表">
            <el-input
              v-model="targetsText"
              type="textarea"
              :rows="8"
              class="rs-textarea--code"
              placeholder="每行一个，支持两种写法：
10.0.0.5:11434
10.0.0.6        （不带端口 = 跑全部默认端口）"
            />
          </el-form-item>
          <el-form-item label="并发">
            <el-input-number v-model="concurrency" :min="1" :max="50" />
          </el-form-item>
        </el-form>

        <p class="rs-tool-pane__hint">默认端口 {{ defaultPorts.length }} 个</p>
        <el-button type="primary" :loading="scanning" @click="runScan">开始探测</el-button>
      </section>

      <section class="rs-tool-pane rs-tool-pane--result">
        <RsState
          v-if="!result"
          state="empty"
          title="还没有探测结果"
          description="填目标点「开始探测」。命中后会给出服务类型、证据路径和下一步验证入口 —— 建议逐条手工确认后再写进报告。"
          inline
          bare
        />

        <template v-else>
          <RsFacets :items="[
            { label: '命中总数', value: result.total, tone: result.total ? 'danger' : 'success' },
            { label: '严重', value: result.by_level.critical || 0, tone: 'danger' },
            { label: '高危', value: result.by_level.high || 0, tone: 'warning' },
            { label: '中危', value: result.by_level.medium || 0, tone: 'accent' },
          ]" label="暴露面统计" />

          <div class="rs-section">
            <h3 class="rs-section__title">命中详情</h3>
            <div class="rs-section__actions">
              <el-button v-if="result.items.length" size="small" @click="copyAll">复制为报告表格</el-button>
              <ImportToProject v-if="result.items.length" source="ai_scan" :payload="result" />
            </div>
          </div>

          <el-table v-if="result.items.length" :data="result.items" size="small" class="rs-w-full">
            <el-table-column label="级别" width="90">
              <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
            </el-table-column>
            <el-table-column prop="service" label="服务" width="180" />
            <el-table-column label="地址" width="190">
              <template #default="{ row }"><span class="rs-mono">{{ row.host }}:{{ row.port }}</span></template>
            </el-table-column>
            <el-table-column label="证据" min-width="220">
              <template #default="{ row }"><code class="rs-mono rs-cell-sub">{{ row.evidence }}</code></template>
            </el-table-column>
            <el-table-column label="下一步" width="160">
              <template #default="{ row }">
                <code v-if="row.verify_path" class="rs-mono rs-cell-sub">{{ row.verify_path }}</code>
                <span v-else class="rs-cell-sub">—</span>
              </template>
            </el-table-column>
          </el-table>

          <p v-else class="rs-hint">
            这一轮没有命中。可能是目标不在线、端口没开，或者服务加了认证 —— 值得回头用 nmap 确认端口状态。
          </p>
        </template>
      </section>
    </div>

    <el-drawer v-model="showSignatures" title="AI 服务指纹库" size="520px">
      <el-table :data="signatures" class="rs-w-full">
        <el-table-column prop="name" label="服务" width="160" />
        <el-table-column prop="port" label="端口" width="70" align="right" />
        <el-table-column label="级别" width="80">
          <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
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
import { RsState, RsFacets } from '../components/ui'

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

