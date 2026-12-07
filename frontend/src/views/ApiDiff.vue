<template>
  <div class="api-diff">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">API 业务逻辑越权</h2>
        <p class="rs-page-head__desc">
          同一请求换不同身份，比对返回差异 —— BOLA / BFLA 只能这么测。
          至少两个身份：一个高权限、一个低权限；只有一个账号时比不出任何东西。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="openRules">检查规则清单<el-badge v-if="rules.length" :value="rules.length" style="margin-left: 6px" /></el-button>
      </div>
    </div>

    <div class="card" style="padding: 20px">
      <el-form label-width="90px">
        <el-form-item label="请求">
          <el-select v-model="method" style="width: 110px; margin-right: 8px">
            <el-option v-for="m in ['GET','POST','PUT','DELETE','PATCH']" :key="m" :label="m" :value="m" />
          </el-select>
          <el-input v-model="url" placeholder="http://target/api/users/1001" style="width: calc(100% - 130px)" />
        </el-form-item>
        <el-form-item label="公共 Header">
          <el-input v-model="commonHeaders" type="textarea" :rows="2"
            placeholder='{"Content-Type":"application/json"}（所有身份都带）' />
        </el-form-item>
        <el-form-item label="请求体">
          <el-input v-model="body" type="textarea" :rows="2" placeholder='{"id":1001}' />
        </el-form-item>
      </el-form>

      <div class="id-head">
        <span>身份（至少两个）</span>
        <el-button size="small" :disabled="identities.length >= 8" @click="addIdentity">+ 添加</el-button>
      </div>

      <div v-for="(idn, i) in identities" :key="i" class="id-row">
        <el-input v-model="idn.label" placeholder="身份名" style="width: 150px" />
        <el-input v-model="idn.headers" type="textarea" :rows="1"
          placeholder='{"Authorization":"Bearer xxx"}' style="flex: 1" />
        <el-button size="small" text type="danger" :disabled="identities.length <= 2" @click="identities.splice(i, 1)">删</el-button>
      </div>

      <div style="margin-top: 16px">
        <el-button type="primary" :loading="running" @click="run">开始对比</el-button>
        <span class="sub">平台会代发请求，云元数据与 127.0.0.1 被禁止</span>
      </div>
    </div>

    <div v-if="result" style="margin-top: 16px">
      <div v-if="result.error" class="card" style="padding: 16px">
        <el-alert type="warning" :title="result.error" :closable="false" show-icon />
      </div>

      <template v-else>
        <div class="card verdict" :class="'v-' + result.verdict" style="padding: 18px 20px">
          <div class="v-head">
            <b>{{ verdictLabel(result.verdict) }}</b>
            <el-tag size="small" :type="confType(result.confidence)">置信度 {{ result.confidence }}</el-tag>
          </div>
          <div class="v-explain">{{ result.explain }}</div>
          <div class="v-url">{{ result.method }} {{ result.url }}</div>
          <div style="margin-top: 12px"><ImportToProject source="api_diff" :payload="result" /></div>
        </div>

        <div v-if="Object.keys(result.shared_ids || {}).length" class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>跨身份出现的 ID</h4>
          <div class="sub" style="margin-bottom: 8px">同一个 ID 被多个身份的响应同时返回，通常是越权的第一信号。</div>
          <div v-for="(who, id) in result.shared_ids" :key="id" class="shared">
            <code>{{ id }}</code> → {{ who.join('、') }}
          </div>
        </div>

        <div class="card" style="padding: 16px 20px; margin-top: 12px">
          <h4>逐身份结果</h4>
          <el-table :data="result.results" size="small" style="width: 100%">
            <el-table-column prop="label" label="身份" width="140" />
            <el-table-column label="状态码" width="90">
              <template #default="{ row }">
                <el-tag :type="row.status >= 200 && row.status < 300 ? 'success' : row.status >= 400 ? 'danger' : 'info'" size="small">
                  {{ row.status || 'ERR' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="length" label="长度" width="90" />
            <el-table-column label="响应体指纹" width="130">
              <template #default="{ row }"><code class="mono">{{ row.body_hash || '-' }}</code></template>
            </el-table-column>
            <el-table-column label="响应预览" min-width="240">
              <template #default="{ row }">
                <span class="preview">{{ (row.body || '').slice(0, 160) }}</span>
              </template>
            </el-table-column>
            <el-table-column label="" width="70">
              <template #default="{ row }">
                <el-button size="small" text @click="showBody(row)">全文</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="card" style="padding: 14px 20px; margin-top: 12px">
          <span class="sub">{{ result.note }}</span>
        </div>
      </template>
    </div>

    <el-dialog v-model="bodyVisible" :title="bodyTitle" width="760px">
      <pre class="raw">{{ bodyText }}</pre>
    </el-dialog>
    <!-- 规则清单：内置检测规则，用户看得到「到底检了什么」 -->
    <el-drawer v-model="rulesVisible" title="越权检测规则清单" size="620px">
      <p class="rs-form-hint" style="margin-bottom: 12px">
        平台按这些规则比较多个身份的响应差异。规则是内置的，不能增删。
      </p>
      <RsState v-if="!rules.length" state="empty" title="没有取到规则清单" description="后端未返回规则，或当前版本未提供。" inline />
      <el-table v-else :data="rules" size="small" style="width: 100%">
        <el-table-column label="规则" min-width="160">
          <template #default="{ row }"><span class="rs-mono">{{ row.id || row.name }}</span></template>
        </el-table-column>
        <el-table-column label="说明" min-width="260">
          <template #default="{ row }"><span>{{ row.description || row.desc || row.title || '—' }}</span></template>
        </el-table-column>
        <el-table-column label="判定" width="100">
          <template #default="{ row }">
            <span class="rs-sev" :class="row.severity === 'critical' ? 'critical' : row.severity === 'high' ? 'high' : 'medium'">
              {{ row.severity || 'medium' }}
            </span>
          </template>
        </el-table-column>
      </el-table>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'
import { RsState } from '../components/ui'

const method = ref('GET')
const url = ref('')
const commonHeaders = ref('')
const body = ref('')
const running = ref(false)
const result = ref(null)
const bodyVisible = ref(false)
const bodyText = ref('')
const bodyTitle = ref('')

// 内置越权规则清单
const rulesVisible = ref(false)
const rules = ref([])

async function openRules() {
  rulesVisible.value = true
  if (rules.value.length) return
  try {
    const res = await api.get('/tools/api-diff/rules')
    rules.value = res.items || res.rules || (Array.isArray(res) ? res : [])
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '加载规则失败')
  }
}

const identities = ref([
  { label: '身份 A', headers: '' },
  { label: '身份 B', headers: '' },
])

function addIdentity() {
  if (identities.value.length >= 8) return
  identities.value.push({ label: `身份 ${String.fromCharCode(65 + identities.value.length)}`, headers: '' })
}

function parseJson(s, fallback = {}) {
  if (!s || !s.trim()) return fallback
  try { return JSON.parse(s) } catch { throw new Error('Header 不是合法 JSON') }
}

const VERDICT = {
  bola_suspect: '疑似对象级越权（BOLA）',
  identical: '所有身份返回一致',
  bfla_protected: '权限分层生效',
  all_denied: '全部被拒',
  review: '需要人工确认',
  server_error: '服务端异常',
  unknown: '结果不典型',
}
const verdictLabel = (v) => VERDICT[v] || v
const confType = (c) => ({ high: 'danger', medium: 'warning', low: 'info', info: 'success' }[c] || '')

async function run() {
  if (!url.value.trim()) { ElMessage.warning('先填目标 URL'); return }
  running.value = true
  result.value = null
  try {
    const ids = identities.value.map(x => {
      if (!x.label?.trim()) throw new Error('身份名不能为空')
      return { label: x.label.trim(), headers: parseJson(x.headers) }
    })
    result.value = await api.post('/tools/api-diff', {
      url: url.value.trim(),
      method: method.value,
      headers: parseJson(commonHeaders.value),
      body: body.value,
      identities: ids,
    })
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || e.message || '对比失败')
  } finally { running.value = false }
}

function showBody(row) {
  bodyText.value = row.body || '(空)'
  bodyTitle.value = `${row.label} 的响应`
  bodyVisible.value = true
}
</script>

<style scoped>
.api-diff { max-width: 1100px; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint, .sub { color: var(--rs-text-secondary); font-size: 13px; }
.id-row { display: flex; gap: 8px; align-items: flex-start; margin-bottom: 8px; }
.verdict { padding: 12px 14px; border-radius: var(--rs-r-2); background: var(--rs-bg-panel); border: 1px solid var(--rs-border-subtle); }
.v-bola_suspect { background: var(--rs-danger-dim); border-color: var(--rs-danger-glow); }
.v-identical { background: var(--rs-warning-dim); border-color: var(--rs-warning-glow); }
.v-bfla_protected { background: var(--rs-success-dim); border-color: var(--rs-success-glow); }
.v-head { display: flex; align-items: center; gap: 10px; font-size: 15px; margin-bottom: 8px; }
.v-explain { font-size: 13px; line-height: 1.7; }
.v-url { font-family: ui-monospace, monospace; font-size: 12px; color: var(--rs-text-secondary); margin-top: 8px; }
.shared { font-size: 13px; margin: 4px 0; }
.shared code { background: var(--rs-bg-secondary); padding: 1px 6px; border-radius: 3px; }
.mono { font-family: ui-monospace, monospace; font-size: 11px; }
.preview { font-family: ui-monospace, monospace; font-size: 11px; color: var(--rs-text-secondary); }
h4 { margin: 0 0 8px; font-size: 14px; }
.raw { background: var(--rs-bg-inset); color: var(--rs-text-primary); padding: 14px; border-radius: 6px; font-size: 12px; white-space: pre-wrap; word-break: break-all; max-height: 460px; overflow: auto; }
</style>