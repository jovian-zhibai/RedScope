<template>
  <div class="cicd">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">CI/CD 供应链检测</h2>
        <p class="rs-page-head__desc">GitHub Actions 静态审计：pull_request_target、未锁 SHA、脚本注入</p>
      </div>
    </div>

    <el-alert
      type="info" :closable="false" show-icon
      title="纯静态分析"
      description="只读文本，不访问网络、不执行工作流。把 .github/workflows 下任意 yml 的内容贴进来即可。"
      style="margin-bottom: 20px"
    />

    <div class="card" style="padding: 20px">
      <el-form label-width="90px">
        <el-form-item label="文件名">
          <el-input v-model="fileName" placeholder=".github/workflows/ci.yml" style="width: 320px" />
        </el-form-item>
        <el-form-item label="工作流内容">
          <el-input v-model="yamlText" type="textarea" :rows="14" placeholder="粘贴 YAML 原文" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="running" @click="audit">开始审计</el-button>
          <el-button @click="loadSample">填个示例</el-button>
          <el-button @click="showRules = true">规则清单</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div v-if="result" class="card" style="padding: 20px; margin-top: 16px">
      <div class="summary">
        <span>发现 <b>{{ result.total }}</b> 个问题</span>
        <ImportToProject source="cicd" :payload="result" style="margin-left: 12px" />
        <el-tag v-if="result.by_level.critical" type="danger" effect="dark">严重 {{ result.by_level.critical }}</el-tag>
        <el-tag v-if="result.by_level.high" type="warning">高危 {{ result.by_level.high }}</el-tag>
        <el-tag v-if="result.by_level.medium" type="info">中危 {{ result.by_level.medium }}</el-tag>
      </div>

      <div v-if="!result.total" class="ok">没发现明显问题。这个工作流看起来还算干净。</div>

      <div v-for="(f, i) in result.items" :key="i" class="finding">
        <div class="f-head">
          <el-tag :type="levelType(f.level)" size="small" effect="dark">{{ f.level }}</el-tag>
          <code class="rule">{{ f.rule }}</code>
        </div>
        <div class="f-detail">{{ f.detail }}</div>
        <pre v-if="f.evidence" class="f-ev">{{ f.evidence }}</pre>
        <div v-if="f.fix" class="f-fix">修法：{{ f.fix }}</div>
      </div>
    </div>

    <el-drawer v-model="showRules" title="检测规则" size="480px">
      <el-table :data="rules" style="width: 100%">
        <el-table-column label="级别" width="80">
          <template #default="{ row }">
            <el-tag :type="levelType(row.level)" size="small">{{ row.level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="id" label="规则" width="180" />
        <el-table-column prop="title" label="说明" min-width="180" />
      </el-table>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'

const fileName = ref('.github/workflows/ci.yml')
const yamlText = ref('')
const running = ref(false)
const result = ref(null)
const rules = ref([])
const showRules = ref(false)

function levelType(l) {
  return { critical: 'danger', high: 'warning', medium: 'info', low: '' }[l] || ''
}

const SAMPLE = `name: CI
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: echo title
        run: echo "\${{ github.event.pull_request.title }}"
      - uses: some-org/some-action@v1
      - run: curl -fsSL https://example.com/install.sh | bash
`

function loadSample() { yamlText.value = SAMPLE }

async function audit() {
  if (!yamlText.value.trim()) { ElMessage.warning('先贴内容'); return }
  running.value = true
  try {
    result.value = await api.post('/tools/cicd/audit', { files: { [fileName.value]: yamlText.value } })
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '审计失败')
  } finally { running.value = false }
}

onMounted(async () => {
  try { const r = await api.get('/tools/cicd/rules'); rules.value = r.rules || [] } catch {}
})
</script>

<style scoped>
.cicd { max-width: 1000px; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint { color: var(--rs-text-secondary); font-size: 13px; }
.summary { display: flex; align-items: center; gap: 12px; font-size: 14px; margin-bottom: 12px; }
.ok { color: var(--rs-text-secondary); font-size: 13px; padding: 12px 0; }
.finding { border: 1px solid var(--rs-border-subtle); border-radius: var(--rs-r-2); padding: 10px 14px; margin-bottom: 8px; }
.f-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.rule { font-family: ui-monospace, monospace; font-size: 12px; color: var(--rs-text-secondary); }
.f-detail { font-size: 13px; line-height: 1.7; }
.f-ev { background: var(--rs-bg-sunken, var(--rs-bg-inset)); border-radius: 4px; padding: 8px 10px; font-size: 12px; font-family: ui-monospace, monospace; white-space: pre-wrap; margin: 8px 0 0; }
.f-fix { font-size: 12px; color: var(--rs-text-secondary); margin-top: 6px; }
</style>