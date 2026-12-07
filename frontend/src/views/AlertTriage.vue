<template>
  <div class="alert-triage">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">告警分析</h2>
        <p class="rs-page-head__desc">
          WAF / EDR / 态势感知导出的告警，几千条先按可利用性排序，再人工看。
          分诊结果直接告诉你「哪几条今晚必须核」。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="showRules = true">识别规则</el-button>
      </div>
    </div>

    <div class="rs-tool-grid">
      <!-- 左侧：输入常驻，结果滚动时不跟着跑 -->
      <section class="rs-tool-pane">
        <div class="rs-tool-pane__head">
          <h3 class="rs-tool-pane__title">告警数据</h3>
          <p class="rs-tool-pane__hint">上传文件或直接粘贴。列名支持中英文，如「时间,源IP,规则名称,级别,详情」。</p>
        </div>

        <input ref="fileInput" type="file" accept=".csv,.json,.txt" class="alert-file" @change="onFile" />
        <div class="rs-tool-pane__actions">
          <el-button @click="$refs.fileInput.click()">选择文件</el-button>
          <span v-if="fileName" class="rs-tool-pane__hint">{{ fileName }}（{{ content.split('\n').length }} 行）</span>
        </div>

        <el-form label-position="top">
          <el-form-item label="格式">
            <el-radio-group v-model="format">
              <el-radio-button value="auto">自动</el-radio-button>
              <el-radio-button value="csv">CSV</el-radio-button>
              <el-radio-button value="json">JSON</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="内容">
            <el-input
              v-model="content"
              type="textarea"
              :rows="12"
              class="rs-textarea--code"
              placeholder="粘贴 CSV（需含表头）或 JSON 数组"
            />
          </el-form-item>
        </el-form>

        <div class="rs-tool-pane__actions">
          <el-button type="primary" :loading="running" @click="run">开始分析</el-button>
          <el-button @click="loadSample">填个示例</el-button>
        </div>
      </section>

      <!-- 右侧：结论 -->
      <section class="rs-tool-pane rs-tool-pane--result">
        <RsState
          v-if="!result"
          state="empty"
          title="还没有分诊结果"
          description="贴一段告警（几十条就够看出规律），点「开始分析」。会按可利用性分成「必须核查 / 疑似误报 / 其余」三组，并给出高频来源。"
          inline
          bare
        />

        <template v-else>
          <!-- 解析失败：把实际列名摊开，别让用户猜格式 -->
          <div v-if="result.error" class="rs-banner rs-banner--danger">
            <span class="rs-banner__label">解析失败</span>
            <span class="rs-banner__text">{{ result.error }}</span>
            <p v-if="result.available_columns" class="rs-hint">
              实际列名：{{ result.available_columns.join('、') }}
            </p>
          </div>

          <template v-else>
            <RsFacets :items="[
              { label: '告警条数', value: result.rows },
              { label: '聚合后', value: result.groups, tone: 'accent' },
              { label: '必须核查', value: result.summary.must_check, tone: 'danger' },
              { label: '疑似误报', value: result.summary.likely_false_positive, tone: 'warning' },
              { label: '其余', value: result.summary.other },
            ]" label="告警分诊统计" />

            <section class="rs-block">
              <div class="rs-section">
                <h3 class="rs-section__title">必须核查（{{ result.must_check.length }}）</h3>
                <span class="rs-section__hint">高价值信号或高危，且不像已知误报</span>
              </div>
              <el-table :data="result.must_check" size="small" class="rs-w-full" max-height="420">
                <el-table-column label="级别" width="90">
                  <template #default="{ row }">
                    <span class="rs-sev" :class="row.level">{{ row.level }}</span>
                  </template>
                </el-table-column>
                <el-table-column prop="rule" label="规则" width="200" show-overflow-tooltip />
                <el-table-column prop="src_ip" label="源 IP" width="140">
                  <template #default="{ row }"><span class="rs-mono">{{ row.src_ip }}</span></template>
                </el-table-column>
                <el-table-column prop="count" label="次数" width="80" align="right">
                  <template #default="{ row }"><span class="rs-num">{{ row.count }}</span></template>
                </el-table-column>
                <el-table-column label="命中信号" width="130">
                  <template #default="{ row }">
                    <span v-if="row.high_value" class="rs-sev critical">{{ row.high_value }}</span>
                    <span v-else class="rs-cell-sub">—</span>
                  </template>
                </el-table-column>
                <el-table-column prop="sample_payload" label="样本内容" min-width="200" show-overflow-tooltip />
              </el-table>
            </section>

            <section v-if="result.likely_false_positive.length" class="rs-block">
              <div class="rs-section">
                <h3 class="rs-section__title">疑似误报（{{ result.likely_false_positive.length }}）</h3>
                <span class="rs-section__hint">命中监控、扫描器自检、CDN 回源等特征 —— 关之前仍需确认</span>
              </div>
              <el-table :data="result.likely_false_positive" size="small" class="rs-w-full" max-height="300">
                <el-table-column prop="rule" label="规则" width="220" show-overflow-tooltip />
                <el-table-column prop="src_ip" label="源 IP" width="140">
                  <template #default="{ row }"><span class="rs-mono">{{ row.src_ip }}</span></template>
                </el-table-column>
                <el-table-column prop="count" label="次数" width="80" align="right">
                  <template #default="{ row }"><span class="rs-num">{{ row.count }}</span></template>
                </el-table-column>
                <el-table-column label="判定依据" min-width="180">
                  <template #default="{ row }">
                    <span class="rs-cell-sub">{{ row.false_positive_hint }}</span>
                  </template>
                </el-table-column>
              </el-table>
            </section>

            <section v-if="result.other.length" class="rs-block">
              <div class="rs-section">
                <h3 class="rs-section__title">其余（{{ result.other.length }}）</h3>
              </div>
              <el-table :data="result.other" size="small" class="rs-w-full" max-height="300">
                <el-table-column label="级别" width="90">
                  <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
                </el-table-column>
                <el-table-column prop="rule" label="规则" width="220" show-overflow-tooltip />
                <el-table-column prop="src_ip" label="源 IP" width="140">
                  <template #default="{ row }"><span class="rs-mono">{{ row.src_ip }}</span></template>
                </el-table-column>
                <el-table-column prop="count" label="次数" width="80" align="right">
                  <template #default="{ row }"><span class="rs-num">{{ row.count }}</span></template>
                </el-table-column>
                <el-table-column prop="sample_payload" label="样本" min-width="200" show-overflow-tooltip />
              </el-table>
            </section>

            <section class="rs-block">
              <div class="rs-section">
                <h3 class="rs-section__title">高频来源 / 规则</h3>
              </div>
              <div class="alert-top">
                <div>
                  <span class="rs-section__hint">来源 IP</span>
                  <div v-for="s in result.top_sources" :key="s.ip" class="alert-top__row">
                    <code class="rs-mono">{{ s.ip }}</code><span class="rs-num">{{ s.count }}</span>
                  </div>
                </div>
                <div>
                  <span class="rs-section__hint">规则</span>
                  <div v-for="r in result.top_rules" :key="r.rule" class="alert-top__row">
                    <span class="rs-ellipsis">{{ r.rule }}</span><span class="rs-num">{{ r.count }}</span>
                  </div>
                </div>
              </div>
              <p v-if="result.note" class="rs-hint">{{ result.note }}</p>
            </section>
          </template>
        </template>
      </section>
    </div>

    <el-drawer v-model="showRules" title="识别规则" size="500px">
      <h4>字段自动识别</h4>
      <p class="rs-hint">支持列名：{{ (rules.fields || []).join('、') }}</p>
      <h4>高价值信号</h4>
      <div v-for="h in rules.high_value_hints || []" :key="h.pattern" class="alert-rule">
        <span class="rs-sev critical">{{ h.reason }}</span>
      </div>
      <h4>误报特征</h4>
      <div v-for="f in rules.false_positive_hints || []" :key="f.pattern" class="alert-rule">
        <span class="rs-cell-sub">{{ f.reason }}</span>
      </div>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import { RsState, RsFacets } from '../components/ui'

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
.alert-file { display: none; }

.rs-tool-pane__actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
}

.alert-top {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--rs-space-24);
}

.alert-top__row {
  display: flex;
  justify-content: space-between;
  gap: var(--rs-space-8);
  padding: var(--rs-space-4) 0;
  border-bottom: 1px solid var(--rs-border-subtle);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
}

.alert-rule { margin: var(--rs-space-6) 0; }

@media (max-width: 760px) {
  .alert-top { grid-template-columns: 1fr; }
}
</style>