<template>
  <div class="log-analysis">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">日志分析</h2>
        <p class="rs-page-head__desc">
          上传 access.log，按规则找注入、WebShell、扫描、爆破的痕迹。纯离线处理，不联网。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="showRules = true">规则清单</el-button>
      </div>
    </div>

    <div class="rs-tool-grid">
      <!-- 左侧：输入常驻 -->
      <section class="rs-tool-pane">
        <div class="rs-tool-pane__head">
          <h3 class="rs-tool-pane__title">日志数据</h3>
          <p class="rs-tool-pane__hint">支持 nginx / apache 默认格式、JSON 行、CSV。文件大时优先选文件，粘贴会卡编辑器。</p>
        </div>

        <input ref="fileInput" type="file" accept=".log,.txt,.json,.csv" class="log-file" @change="onFile" />
        <div class="rs-tool-pane__actions">
          <el-button @click="$refs.fileInput.click()">选择文件</el-button>
          <span v-if="fileName" class="rs-tool-pane__hint">
            {{ fileName }}（{{ (content.length / 1024 / 1024).toFixed(2) }} MB）
          </span>
        </div>

        <el-form label-position="top">
          <el-form-item label="格式">
            <el-radio-group v-model="format">
              <el-radio-button value="auto">自动识别</el-radio-button>
              <el-radio-button value="nginx">nginx</el-radio-button>
              <el-radio-button value="json">JSON 行</el-radio-button>
              <el-radio-button value="csv">CSV</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="日志内容">
            <el-input
              v-model="content"
              type="textarea"
              :rows="12"
              class="rs-textarea--code"
              placeholder='粘贴日志，例如：1.2.3.4 - - [05/Dec/2026:10:00:00 +0800] "GET /index.php?id=1 union select 1 HTTP/1.1" 200 512'
            />
          </el-form-item>
        </el-form>

        <div class="rs-tool-pane__actions">
          <el-button type="primary" :loading="running" @click="analyze">开始分析</el-button>
          <el-button @click="loadSample">填个示例</el-button>
        </div>
      </section>

      <!-- 右侧：结论 -->
      <section class="rs-tool-pane rs-tool-pane--result">
        <RsState
          v-if="!result"
          state="empty"
          title="还没有分析结果"
          description="贴一份日志，点「开始分析」。会按规则分组命中、按来源 IP 聚合，命中的原始行可以逐条看。"
          inline
          bare
        />

        <div v-else-if="result.error" class="rs-banner rs-banner--danger">
          <span class="rs-banner__label">解析失败</span>
          <span class="rs-banner__text">{{ result.error }}</span>
        </div>

        <template v-else>
          <RsFacets :items="[
            { label: '解析行数', value: result.parsed },
            { label: '命中总数', value: result.total_hits, tone: 'danger' },
            { label: '涉及 IP', value: result.by_ip.length, tone: 'accent' },
            { label: '识别格式', value: result.format },
            { label: '严重', value: result.levels.critical || 0, tone: 'danger' },
            { label: '高危', value: result.levels.high || 0, tone: 'warning' },
          ]" label="日志分析统计" />

          <section class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">规则命中分布</h3>
            </div>
            <div class="log-tags">
              <span v-for="(n, k) in result.summary" :key="k" class="log-tag">
                {{ ruleName(k) }}<b>{{ n }}</b>
              </span>
            </div>
          </section>

          <section class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">按来源 IP 聚合</h3>
              <span class="rs-section__hint">{{ result.by_ip.length }} 个来源</span>
            </div>
            <el-table :data="result.by_ip" size="small" class="rs-w-full">
              <el-table-column label="级别" width="85">
                <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
              </el-table-column>
              <el-table-column prop="ip" label="IP" width="160">
                <template #default="{ row }"><span class="rs-mono">{{ row.ip }}</span></template>
              </el-table-column>
              <el-table-column prop="count" label="命中" width="80" align="right">
                <template #default="{ row }"><span class="rs-num">{{ row.count }}</span></template>
              </el-table-column>
              <el-table-column prop="total_req" label="总请求" width="90" align="right">
                <template #default="{ row }"><span class="rs-num">{{ row.total_req }}</span></template>
              </el-table-column>
              <el-table-column label="触发的规则">
                <template #default="{ row }">
                  <span v-for="r in row.rules" :key="r" class="log-tag log-tag--sm">{{ r }}</span>
                </template>
              </el-table-column>
            </el-table>
          </section>

          <section class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">命中明细</h3>
              <span class="rs-section__hint">前 {{ result.returned }} 条</span>
              <div class="rs-section__actions">
                <el-button size="small" @click="copyReport">复制为报告表格</el-button>
                <ImportToProject source="log_analysis" :payload="result" />
              </div>
            </div>
            <el-table :data="result.hits" size="small" class="rs-w-full" max-height="520">
              <el-table-column label="级别" width="85">
                <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
              </el-table-column>
              <el-table-column prop="ts" label="时间" width="160">
                <template #default="{ row }"><span class="rs-mono rs-cell-sub">{{ row.ts }}</span></template>
              </el-table-column>
              <el-table-column prop="ip" label="IP" width="130">
                <template #default="{ row }"><span class="rs-mono">{{ row.ip }}</span></template>
              </el-table-column>
              <el-table-column prop="rule_name" label="规则" width="100" />
              <el-table-column prop="path" label="路径" min-width="200" show-overflow-tooltip />
              <el-table-column label="原始日志" width="90" align="right">
                <template #default="{ row }">
                  <el-button size="small" text type="primary" @click="showRaw(row.raw)">查看</el-button>
                </template>
              </el-table-column>
            </el-table>
          </section>
        </template>
      </section>
    </div>

    <el-drawer v-model="showRules" title="检测规则" size="500px">
      <h4>模式规则</h4>
      <el-table :data="rules.pattern_rules || []" size="small" class="rs-w-full">
        <el-table-column label="级别" width="80">
          <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
        </el-table-column>
        <el-table-column prop="name" label="规则" width="120" />
        <el-table-column prop="pattern_count" label="模式数" width="80" align="right" />
      </el-table>
      <h4>阈值规则</h4>
      <ul class="log-rule-list">
        <li v-for="(v, k) in rules.thresholds" :key="k"><code class="rs-mono">{{ k }}</code> = {{ v }}</li>
      </ul>
    </el-drawer>

    <el-dialog v-model="rawVisible" title="原始日志行" width="720px" class="rs-dialog--md">
      <pre class="rs-code">{{ rawText }}</pre>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'
import { RsState, RsFacets } from '../components/ui'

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
.log-file { display: none; }

.rs-tool-pane__actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
}

.log-tags { display: flex; flex-wrap: wrap; gap: var(--rs-space-6); }

.log-tag {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-6);
  padding: 2px var(--rs-space-8);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-pill);
  background: var(--rs-bg-panel);
  color: var(--rs-text-secondary);
  font-size: var(--rs-fs-meta);
}

.log-tag b { color: var(--rs-text-primary); font-family: var(--rs-font-mono); }
.log-tag--sm { border-radius: var(--rs-r-1); font-size: var(--rs-fs-label); }

.log-rule-list {
  margin: var(--rs-space-8) 0 0;
  padding-left: var(--rs-space-20);
  font-size: var(--rs-fs-meta);
  line-height: 1.9;
  color: var(--rs-text-secondary);
}
</style>