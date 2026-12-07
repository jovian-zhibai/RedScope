<template>
  <div class="cicd">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">CI/CD 供应链检测</h2>
        <p class="rs-page-head__desc">GitHub Actions 静态审计：pull_request_target、未锁 SHA、脚本注入</p>
      </div>
    </div>

    <div class="rs-tool-grid">
      <!-- 左侧：输入常驻 -->
      <section class="rs-tool-pane">
        <div class="rs-tool-pane__head">
          <h3 class="rs-tool-pane__title">工作流 YAML</h3>
          <p class="rs-tool-pane__hint">只读文本、不访问网络、不执行工作流。把 .github/workflows 下任意 yml 贴进来即可。</p>
        </div>
        <el-form label-position="top">
          <el-form-item label="文件名">
            <el-input v-model="fileName" placeholder=".github/workflows/ci.yml" class="rs-mono" />
          </el-form-item>
          <el-form-item label="工作流内容">
            <el-input v-model="yamlText" type="textarea" :rows="16" class="rs-textarea--code" placeholder="粘贴 YAML 原文" />
          </el-form-item>
        </el-form>
        <div class="rs-tool-pane__actions">
          <el-button type="primary" :loading="running" @click="audit">开始审计</el-button>
          <el-button @click="loadSample">填个示例</el-button>
          <el-button text @click="showRules = true">规则清单</el-button>
        </div>
      </section>

      <!-- 右侧：结论 -->
      <section class="rs-tool-pane rs-tool-pane--result">
        <RsState
          v-if="!result"
          state="empty"
          title="还没有审计结果"
          description="贴一段工作流 YAML，点「开始审计」。检出的是 pull_request_target 检出 PR 代码、第三方 action 未锁 SHA、表达式直接注入 run 这几类。"
          inline
          bare
        />

        <template v-else>
          <div class="rs-tool-summary">
            <div class="rs-tool-summary__count">
              <span class="rs-tool-summary__value" :class="{ 'is-zero': !result.total }">{{ result.total }}</span>
              <span class="rs-tool-summary__label">个问题</span>
            </div>
            <div class="rs-tool-summary__levels">
              <span v-if="result.by_level.critical" class="rs-sev critical">严重 {{ result.by_level.critical }}</span>
              <span v-if="result.by_level.high" class="rs-sev high">高危 {{ result.by_level.high }}</span>
              <span v-if="result.by_level.medium" class="rs-sev medium">中危 {{ result.by_level.medium }}</span>
              <span v-if="result.by_level.low" class="rs-sev low">低危 {{ result.by_level.low }}</span>
            </div>
            <ImportToProject source="cicd" :payload="result" />
          </div>

          <p v-if="!result.total" class="rs-hint">没发现明显问题。这个工作流看起来还算干净。</p>

          <article v-for="(f, i) in result.items" :key="i" class="rs-finding">
            <header class="rs-finding__head">
              <span class="rs-sev" :class="f.level">{{ f.level }}</span>
              <code class="rs-finding__rule">{{ f.rule }}</code>
            </header>
            <p class="rs-finding__detail">{{ f.detail }}</p>
            <pre v-if="f.evidence" class="rs-code rs-finding__ev">{{ f.evidence }}</pre>
            <p v-if="f.fix" class="rs-finding__fix">修法：{{ f.fix }}</p>
          </article>
        </template>
      </section>
    </div>

    <el-drawer v-model="showRules" title="检测规则" size="480px">
      <el-table :data="rules" class="rs-w-full">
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
import { RsState } from '../components/ui'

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
.rs-tool-pane__actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
}

.rs-tool-summary {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--rs-space-12);
  padding-bottom: var(--rs-space-12);
  border-bottom: 1px solid var(--rs-border-subtle);
}

.rs-tool-summary__count { display: flex; align-items: baseline; gap: var(--rs-space-4); }

.rs-tool-summary__value {
  font-family: var(--rs-font-mono);
  font-variant-numeric: tabular-nums;
  font-size: var(--rs-fs-metric);
  font-weight: 700;
  color: var(--rs-danger);
}

.rs-tool-summary__value.is-zero { color: var(--rs-success); }

.rs-tool-summary__label { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-tool-summary__levels { display: flex; flex-wrap: wrap; gap: var(--rs-space-6); }

.rs-finding {
  padding: var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.rs-finding__head {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-6);
}

.rs-finding__rule {
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
}

.rs-finding__detail { margin: 0; font-size: var(--rs-fs-body); line-height: var(--rs-lh-body); }

.rs-finding__ev { margin: var(--rs-space-8) 0 0; white-space: pre-wrap; }

.rs-finding__fix { margin: var(--rs-space-6) 0 0; font-size: var(--rs-fs-meta); color: var(--rs-text-secondary); }
</style>