<template>
  <div class="log-analysis">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">日志分析</h2>
        <p class="rs-page-head__desc">上传访问日志，按规则找攻击痕迹——纯离线，不联网</p>
      </div>
    </div>

    <div class="card" style="padding: 20px">
      <el-form label-width="90px">
        <el-form-item label="日志文件">
          <input type="file" accept=".log,.txt,.json,.csv" @change="onFile" style="display: none" ref="fileInput" />
          <el-button @click="$refs.fileInput.click()">选择文件</el-button>
          <span v-if="fileName" class="sub">{{ fileName }}（{{ (content.length / 1024 / 1024).toFixed(2) }} MB）</span>
          <span v-else class="sub">或直接在下面粘贴</span>
        </el-form-item>
        <el-form-item label="格式">
          <el-radio-group v-model="format">
            <el-radio-button value="auto">自动识别</el-radio-button>
            <el-radio-button value="nginx">nginx / apache</el-radio-button>
            <el-radio-button value="json">JSON 行</el-radio-button>
            <el-radio-button value="csv">CSV</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="日志内容">
          <el-input
            v-model="content" type="textarea" :rows="8"
            placeholder='粘贴日志，例如：&#10;1.2.3.4 - - [05/Dec/2026:10:00:00 +0800] "GET /index.php?id=1%20union%20select%201 HTTP/1.1" 200 512 "-" "sqlmap/1.7"'
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="running" @click="analyze">开始分析</el-button>
          <el-button @click="loadSample">填个示例</el-button>
          <el-button @click="showRules = true">规则清单</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div v-if="result" style="margin-top: 16px">
      <div v-if="result.error" class="card" style="padding: 16px">
        <el-alert type="warning" :title="result.error" :closable="false" show-icon />
      </div>

      <template v-else>
        <div class="card stats">
          <div class="stat"><b>{{ result.parsed }}</b><span>解析行数</span></div>
          <div class="stat"><b>{{ result.total_hits }}</b><span>命中总数</span></div>
          <div class="stat"><b>{{ result.by_ip.length }}</b><span>涉及 IP</span></div>
          <div class="stat"><b>{{ result.format }}</b><span>识别格式</span></div>
          <div class="stat" v-if="result.levels.critical"><b class="lv-critical">{{ result.levels.critical }}</b><span>严重</span></div>
          <div class="stat" v-if="result.levels.high"><b class="lv-high">{{ result.levels.high }}</b><span>高危</span></div>
        </div>

        <div class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>规则命中分布</h4>
          <div class="summary-tags">
            <el-tag v-for="(n, k) in result.summary" :key="k" size="large" style="margin: 4px 6px 4px 0">
              {{ ruleName(k) }} <b>{{ n }}</b>
            </el-tag>
          </div>
        </div>

        <div class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>按来源 IP 聚合</h4>
          <el-table :data="result.by_ip" size="small" style="width: 100%">
            <el-table-column label="级别" width="85">
              <template #default="{ row }">
                <el-tag :type="levelType(row.level)" size="small" effect="dark">{{ row.level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="ip" label="IP" width="160" />
            <el-table-column prop="count" label="命中" width="80" />
            <el-table-column prop="total_req" label="总请求" width="90" />
            <el-table-column label="触发的规则">
              <template #default="{ row }">
                <el-tag v-for="r in row.rules" :key="r" size="small" style="margin-right: 4px">{{ r }}</el-tag>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="card" style="padding: 16px 20px; margin-top: 12px">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
            <h4 style="margin: 0">命中明细（前 {{ result.returned }} 条）</h4>
            <el-button size="small" @click="copyReport">复制为报告表格</el-button>
            <ImportToProject source="log_analysis" :payload="result" style="margin-left: 8px" />
          </div>
          <el-table :data="result.hits" size="small" style="width: 100%" max-height="520">
            <el-table-column label="级别" width="85">
              <template #default="{ row }">
                <el-tag :type="levelType(row.level)" size="small" effect="dark">{{ row.level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="ts" label="时间" width="150" />
            <el-table-column prop="ip" label="IP" width="130" />
            <el-table-column prop="rule_name" label="规则" width="100" />
            <el-table-column prop="path" label="路径" min-width="200" show-overflow-tooltip />
            <el-table-column label="原始日志" width="90">
              <template #default="{ row }">
                <el-button size="small" text @click="showRaw(row.raw)">查看</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </template>
    </div>

    <el-drawer v-model="showRules" title="检测规则" size="500px">
      <h4>模式规则</h4>
      <el-table :data="rules.pattern_rules || []" size="small" style="width: 100%">
        <el-table-column label="级别" width="80">
          <template #default="{ row }">
            <el-tag :type="levelType(row.level)" size="small">{{ row.level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="name" label="规则" width="120" />
        <el-table-column prop="pattern_count" label="模式数" width="80" />
      </el-table>
      <h4 style="margin-top: 20px">阈值规则</h4>
      <ul class="rule-list">
        <li v-for="(v, k) in rules.thresholds" :key="k"><code>{{ k }}</code> = {{ v }}</li>
      </ul>
    </el-drawer>

    <el-dialog v-model="rawVisible" title="原始日志行" width="720px">
      <pre class="raw-pre">{{ rawText }}</pre>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'

const content = ref('')
const fileName = ref('')
const format = ref('auto')
const running = ref(false)
const result = ref(null)
const showRules = ref(false)
const rules = ref({})
const rawVisible = ref(false)
const rawText = ref('')

const RULE_NAMES = {
  sqli: 'SQL 注入', path_traversal: '路径穿越', webshell: 'WebShell',
  scanner: '扫描器', cmdi: '命令注入', xss: 'XSS', log4j: 'Log4Shell',
  sensitive_file: '敏感文件', bruteforce: '暴力破解', high_freq: '高频访问',
  ua_abnormal: '异常 UA',
}
const ruleName = (k) => RULE_NAMES[k] || k
const levelType = (l) => ({ critical: 'danger', high: 'warning', medium: 'info', low: '' }[l] || '')

const SAMPLE = `10.0.0.9 - - [05/Dec/2026:10:01:02 +0800] "GET /?id=1%20union%20select%201,2,3 HTTP/1.1" 200 1024 "-" "sqlmap/1.7.2#stable"
10.0.0.9 - - [05/Dec/2026:10:01:05 +0800] "GET /admin/../../../etc/passwd HTTP/1.1" 403 162 "-" "sqlmap/1.7.2"
10.0.0.9 - - [05/Dec/2026:10:01:08 +0800] "GET /upload/shell.php?cmd=id HTTP/1.1" 200 38 "-" "Mozilla/5.0"
203.0.113.5 - - [05/Dec/2026:10:02:11 +0800] "POST /api/login HTTP/1.1" 401 90 "-" "python-requests/2.31"
203.0.113.5 - - [05/Dec/2026:10:02:12 +0800] "POST /api/login HTTP/1.1" 401 90 "-" "python-requests/2.31"
10.0.0.7 - - [05/Dec/2026:10:03:00 +0800] "GET /index.html HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"`

function loadSample() { content.value = SAMPLE; fileName.value = ''; format.value = 'nginx' }

function onFile(e) {
  const f = e.target.files?.[0]
  if (!f) return
  if (f.size > 30 * 1024 * 1024) { ElMessage.warning('文件超过 30MB，先截断再传'); return }
  fileName.value = f.name
  const reader = new FileReader()
  reader.onload = () => { content.value = String(reader.result || '') }
  reader.readAsText(f)
}

async function analyze() {
  if (!content.value.trim()) { ElMessage.warning('先选文件或粘贴日志'); return }
  running.value = true
  result.value = null
  try {
    result.value = await api.post('/tools/log/analyze', {
      content: content.value, format: format.value,
    })
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '分析失败')
  } finally { running.value = false }
}

function showRaw(t) { rawText.value = t; rawVisible.value = true }

function copyReport() {
  const rows = result.value.hits.map(h => `| ${h.level} | ${h.ts || '-'} | ${h.ip} | ${h.rule_name} | ${h.status || '-'} | ${h.path || h.raw.slice(0, 60)} |`)
  const md = ['| 级别 | 时间 | 来源 IP | 类型 | 状态码 | 请求 |', '|---|---|---|---|---|---|', ...rows].join('\n')
  navigator.clipboard.writeText(md).then(() => ElMessage.success('已复制'))
}

onMounted(async () => {
  try { rules.value = await api.get('/tools/log/rules') } catch {}
})
</script>

<style scoped>
.log-analysis { max-width: 1200px; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint, .sub { color: var(--rs-text-secondary); font-size: 13px; margin-left: 8px; }
.stats { display: flex; gap: 32px; padding: 16px 20px; }
.stat { display: flex; flex-direction: column; }
.stat b { font-size: 22px; font-family: ui-monospace, monospace; }
.stat span { font-size: 12px; color: var(--rs-text-secondary); }
.lv-critical { color: var(--rs-danger, var(--rs-danger)); }
.lv-high { color: var(--rs-warning, var(--rs-warning)); }
h4 { margin: 0 0 10px; font-size: 14px; }
.summary-tags { line-height: 1.8; }
.rule-list { font-size: 13px; line-height: 1.9; }
.raw-pre { background: var(--rs-bg-inset); color: var(--rs-text-secondary); padding: 14px; border-radius: 6px; font-size: 12px; white-space: pre-wrap; word-break: break-all; max-height: 400px; overflow: auto; }
</style>