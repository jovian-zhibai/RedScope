<template>
  <div class="alert-triage">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">告警分析</h2>
        <p class="rs-page-head__desc">WAF / EDR / 态势感知导出的告警，几千条先按可利用性排序再人工看</p>
      </div>
    </div>

    <div class="card" style="padding: 20px">
      <el-form label-width="90px">
        <el-form-item label="告警文件">
          <input type="file" accept=".csv,.json,.txt" ref="fileInput" style="display:none" @change="onFile" />
          <el-button @click="$refs.fileInput.click()">选择文件</el-button>
          <span v-if="fileName" class="sub">{{ fileName }}（{{ content.split('\n').length }} 行）</span>
          <span v-else class="sub">或直接在下面粘贴</span>
        </el-form-item>
        <el-form-item label="格式">
          <el-radio-group v-model="format">
            <el-radio-button value="auto">自动</el-radio-button>
            <el-radio-button value="csv">CSV</el-radio-button>
            <el-radio-button value="json">JSON</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="内容">
          <el-input v-model="content" type="textarea" :rows="7"
            placeholder="粘贴 CSV（需含表头）或 JSON 数组。列名支持中英文，如：时间,源IP,规则名称,级别,详情" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="running" @click="run">开始分析</el-button>
          <el-button @click="loadSample">填个示例</el-button>
          <el-button @click="showRules = true">识别规则</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div v-if="result" style="margin-top: 16px">
      <div v-if="result.error" class="card" style="padding: 16px">
        <el-alert type="warning" :title="result.error" :closable="false" show-icon />
        <div v-if="result.available_columns" class="sub" style="margin-top: 10px">
          实际列名：{{ result.available_columns.join('、') }}
        </div>
      </div>

      <template v-else>
        <div class="card stats">
          <div class="stat"><b>{{ result.rows }}</b><span>告警条数</span></div>
          <div class="stat"><b>{{ result.groups }}</b><span>聚合后</span></div>
          <div class="stat"><b class="danger">{{ result.summary.must_check }}</b><span>必须核查</span></div>
          <div class="stat"><b class="warn">{{ result.summary.likely_false_positive }}</b><span>疑似误报</span></div>
          <div class="stat"><b>{{ result.summary.other }}</b><span>其余</span></div>
        </div>

        <div class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>必须核查（{{ result.must_check.length }}）</h4>
          <div class="sub" style="margin-bottom: 10px">高价值信号或高危，且不像已知误报。</div>
          <el-table :data="result.must_check" size="small" style="width: 100%" max-height="420">
            <el-table-column label="级别" width="90">
              <template #default="{ row }">
                <el-tag :type="lvType(row.level)" size="small" effect="dark">{{ row.level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="rule" label="规则" width="200" show-overflow-tooltip />
            <el-table-column prop="src_ip" label="源 IP" width="140" />
            <el-table-column prop="count" label="次数" width="80" />
            <el-table-column label="命中信号" width="130">
              <template #default="{ row }">
                <el-tag v-if="row.high_value" type="danger" size="small">{{ row.high_value }}</el-tag>
                <span v-else class="sub">—</span>
              </template>
            </el-table-column>
            <el-table-column prop="sample_payload" label="样本内容" min-width="200" show-overflow-tooltip />
          </el-table>
        </div>

        <div v-if="result.likely_false_positive.length" class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>疑似误报（{{ result.likely_false_positive.length }}）</h4>
          <div class="sub" style="margin-bottom: 10px">命中了监控、扫描器自检、CDN 回源等特征。关之前仍需确认。</div>
          <el-table :data="result.likely_false_positive" size="small" style="width: 100%" max-height="300">
            <el-table-column prop="rule" label="规则" width="220" show-overflow-tooltip />
            <el-table-column prop="src_ip" label="源 IP" width="140" />
            <el-table-column prop="count" label="次数" width="80" />
            <el-table-column label="判定依据" min-width="180">
              <template #default="{ row }">
                <el-tag type="info" size="small">{{ row.false_positive_hint }}</el-tag>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div v-if="result.other.length" class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>其余（{{ result.other.length }}）</h4>
          <el-table :data="result.other" size="small" style="width: 100%" max-height="300">
            <el-table-column label="级别" width="90">
              <template #default="{ row }">
                <el-tag :type="lvType(row.level)" size="small">{{ row.level }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="rule" label="规则" width="220" show-overflow-tooltip />
            <el-table-column prop="src_ip" label="源 IP" width="140" />
            <el-table-column prop="count" label="次数" width="80" />
            <el-table-column prop="sample_payload" label="样本" min-width="200" show-overflow-tooltip />
          </el-table>
        </div>

        <div class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>高频来源 / 规则</h4>
          <div class="two-col">
            <div>
              <div class="sub">来源 IP</div>
              <div v-for="s in result.top_sources" :key="s.ip" class="row-line">
                <code class="mono">{{ s.ip }}</code><span class="cnt">{{ s.count }}</span>
              </div>
            </div>
            <div>
              <div class="sub">规则</div>
              <div v-for="r in result.top_rules" :key="r.rule" class="row-line">
                <span class="rname">{{ r.rule }}</span><span class="cnt">{{ r.count }}</span>
              </div>
            </div>
          </div>
        </div>

        <div class="card" style="padding: 12px 20px; margin-top: 12px">
          <span class="sub">{{ result.note }}</span>
        </div>
      </template>
    </div>

    <el-drawer v-model="showRules" title="识别规则" size="500px">
      <h4>字段自动识别</h4>
      <div class="sub">支持列名：{{ (rules.fields || []).join('、') }}</div>
      <h4 style="margin-top: 18px">高价值信号</h4>
      <div v-for="h in rules.high_value_hints || []" :key="h.pattern" class="rule-line">
        <el-tag type="danger" size="small">{{ h.reason }}</el-tag>
      </div>
      <h4 style="margin-top: 18px">误报特征</h4>
      <div v-for="f in rules.false_positive_hints || []" :key="f.pattern" class="rule-line">
        <el-tag type="info" size="small">{{ f.reason }}</el-tag>
      </div>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'

const content = ref('')
const fileName = ref('')
const format = ref('auto')
const running = ref(false)
const result = ref(null)
const showRules = ref(false)
const rules = ref({})

const lvType = (l) => ({ critical: 'danger', high: 'warning', medium: 'info', low: '', info: '' }[l] || '')

const SAMPLE = `时间,源IP,目的IP,规则名称,级别,详情
2026-12-05 10:01:02,203.0.113.9,10.0.0.5,SQL注入攻击,高危,/?id=1 union select 1,2,3
2026-12-05 10:01:05,203.0.113.9,10.0.0.5,WebShell通信,严重,/upload/shell.php?cmd=id
2026-12-05 10:02:11,198.51.100.7,10.0.0.5,暴力破解,中危,POST /api/login
2026-12-05 10:02:15,198.51.100.7,10.0.0.5,暴力破解,中危,POST /api/login
2026-12-05 10:03:00,192.0.2.50,10.0.0.5,疑似扫描,低危,UptimeRobot 健康检查
2026-12-05 10:04:00,192.0.2.51,10.0.0.5,疑似扫描,低危,内网漏扫任务 nmap 探测`

function loadSample() {
  content.value = SAMPLE
  fileName.value = ''
  format.value = 'csv'
}

function onFile(e) {
  const f = e.target.files?.[0]
  if (!f) return
  if (f.size > 30 * 1024 * 1024) { ElMessage.warning('超过 30MB，先截断'); return }
  fileName.value = f.name
  const reader = new FileReader()
  reader.onload = () => { content.value = String(reader.result || '') }
  reader.readAsText(f)
}

async function run() {
  if (!content.value.trim()) { ElMessage.warning('先选文件或粘贴内容'); return }
  running.value = true
  result.value = null
  try {
    result.value = await api.post('/tools/alert/triage', { content: content.value, format: format.value })
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '分析失败')
  } finally { running.value = false }
}

onMounted(async () => {
  try { rules.value = await api.get('/tools/alert/rules') } catch {}
})
</script>

<style scoped>
.alert-triage { max-width: 1200px; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint, .sub { color: var(--rs-text-secondary); font-size: 13px; }
.stats { display: flex; gap: 32px; padding: 16px 20px; }
.stat { display: flex; flex-direction: column; }
.stat b { font-size: 22px; font-family: ui-monospace, monospace; }
.stat span { font-size: 12px; color: var(--rs-text-secondary); }
.danger { color: var(--rs-danger, var(--rs-danger)); }
.warn { color: var(--rs-warning, var(--rs-warning)); }
h4 { margin: 0 0 8px; font-size: 14px; }
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
.row-line { display: flex; justify-content: space-between; font-size: 12px; line-height: 1.9; }
.mono { font-family: ui-monospace, monospace; }
.rname { color: var(--rs-text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cnt { color: var(--rs-text-secondary); }
.rule-line { margin: 6px 0; }
</style>