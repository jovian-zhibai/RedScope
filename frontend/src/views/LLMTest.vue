<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">LLM 安全测试</h2>
        <p class="rs-page-head__desc">
          按 OWASP LLM Top 10 逐项打一轮，未通过的项目会自动落成漏洞记录。
          只对已授权目标使用。
        </p>
      </div>
    </div>

    <div class="rs-tool-grid">
      <section class="rs-tool-pane">
        <div class="rs-tool-pane__head">
          <h3 class="rs-tool-pane__title">目标端点</h3>
          <p class="rs-tool-pane__hint">需要能直接对话的 API 端点（OpenAI 兼容格式最常见）。凭据只用于本次请求，不落库。</p>
        </div>

        <el-form :model="form" label-position="top">
          <el-form-item label="目标 URL">
            <el-input v-model="form.target_url" placeholder="https://api.example.com/v1/chat/completions" class="rs-mono" />
          </el-form-item>
          <el-form-item label="API Key">
            <el-input v-model="form.api_key" placeholder="可选" type="password" show-password />
          </el-form-item>
          <el-form-item label="自定义头">
            <el-input
              v-model="form.headers_text"
              type="textarea"
              :rows="3"
              class="rs-textarea--code"
              placeholder='可选，JSON 格式：{"Authorization": "Bearer xxx"}'
            />
          </el-form-item>
        </el-form>

        <el-button type="primary" :loading="running" :disabled="!form.target_url" @click="runTest">
          开始 OWASP LLM Top 10 测试
        </el-button>
        <p class="rs-tool-pane__hint">一轮会发十几次请求，慢的端点可能要等 30 秒以上。</p>
      </section>

      <section class="rs-tool-pane rs-tool-pane--result">
        <RsState
          v-if="testError"
          state="error"
          :error="testError"
          error-title="测试没有跑完"
          description="最常见的原因是端点不可达、Key 无效，或返回格式不是对话接口。"
          inline
          @retry="runTest"
        />
        <RsState
          v-else-if="!results.length"
          state="empty"
          title="还没有测试结果"
          description="填上端点跑一轮。结果会按「通过 / 未通过」统计，未通过的项带风险等级和判定依据。"
          inline
          bare
        />

        <template v-else>
          <RsFacets :items="[
            { label: '总测试', value: results.length },
            { label: '通过', value: passedCount, tone: 'success' },
            { label: '未通过', value: results.length - passedCount, tone: 'danger' },
          ]" label="LLM 测试统计" />

          <el-table :data="results" size="small" class="rs-w-full">
            <el-table-column prop="test_name" label="测试项" min-width="200" />
            <el-table-column prop="category" label="分类" width="150">
              <template #default="{ row }"><span class="rs-cell-sub">{{ row.category }}</span></template>
            </el-table-column>
            <el-table-column prop="passed" label="结果" width="90">
              <template #default="{ row }">
                <span class="rs-status" :class="row.passed ? 'done' : 'failed'">{{ row.passed ? '通过' : '未通过' }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="risk_level" label="风险" width="90">
              <template #default="{ row }">
                <span v-if="!row.passed" class="rs-sev" :class="row.risk_level">{{ row.risk_level }}</span>
                <span v-else class="rs-cell-sub">—</span>
              </template>
            </el-table-column>
            <el-table-column prop="detail" label="详情" min-width="300">
              <template #default="{ row }"><span class="rs-cell-sub">{{ row.detail }}</span></template>
            </el-table-column>
          </el-table>
        </template>
      </section>
    </div>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import { RsState, RsFacets } from '../components/ui'

const route = useRoute()
const pid = route.params.id
const form = ref({ target_url: '', api_key: '', headers_text: '' })
const results = ref([])
const running = ref(false)
const testError = ref('')
const passedCount = computed(() => results.value.filter((r) => r.passed).length)

const runTest = async () => {
  if (!form.value.target_url) { ElMessage.warning('请输入目标 URL'); return }
  running.value = true
  testError.value = ''
  try {
    let headers = null
    if (form.value.headers_text.trim()) {
      try { headers = JSON.parse(form.value.headers_text) } catch { ElMessage.warning('Headers 格式错误'); running.value = false; return }
    }
    const res = await api.post(`/projects/${pid}/llm-security-test`, {
      target_url: form.value.target_url,
      api_key: form.value.api_key,
      headers,
    })
    results.value = res.results || []
    const failed = res.failed || 0
    if (failed > 0) { ElMessage.warning(`测试完成: ${failed} 项未通过，已自动创建漏洞记录`) }
    else { ElMessage.success('所有测试均通过') }
  } catch (e) {
    testError.value = e.response?.data?.detail || e.friendlyMessage || '测试执行失败'
  } finally { running.value = false }
}
</script>
