<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">合规检测</h2>
        <p class="rs-page-head__desc">
          等保三级基线检查与 TLS / 国密探针。前者按 SSH 连上目标主机逐项核对配置，
          后者只看证书和握手算法 —— 政企项目要求「是否已完成国密改造」时用这个出结论。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-radio-group v-model="mode" size="small">
          <el-radio-button value="baseline">等保基线</el-radio-button>
          <el-radio-button value="tls">TLS / 国密</el-radio-button>
        </el-radio-group>
      </div>
    </div>

    <!-- ══════════ 等保基线 ══════════ -->
    <template v-if="mode === 'baseline'">
      <RsState
        v-if="loading && !baselines.length"
        state="loading"
        loading-title="正在读取基线项…"
        inline
      />
      <RsState
        v-else-if="!baselines.length"
        state="empty"
        title="没有可用的基线"
        description="基线定义在服务端 baseline 目录里。检查服务端是否正常、以及当前账号权限。"
        action-text="重新加载"
        inline
        @retry="load"
      />
      <div v-else class="rs-pick-grid">
        <article v-for="b in baselines" :key="b.key" class="rs-pick">
          <h3 class="rs-pick__name">{{ b.name }}</h3>
          <p class="rs-pick__meta">{{ b.item_count }} 项检查</p>
          <div class="rs-btn-row">
            <el-button size="small" @click="selectBaseline(b.key)">查看检查项</el-button>
            <el-button size="small" type="primary" @click="openRunDialog(b.key, b.name)">执行检查</el-button>
          </div>
        </article>
      </div>

      <!-- 手动模式：逐项填输出 -->
      <section v-if="manualChecks.length" class="rs-block">
        <div class="rs-section">
          <div>
            <h3 class="rs-section__title">手动检查 — {{ lastRunName }}</h3>
            <p class="rs-section__hint">在目标主机上执行每项命令，把实际输出填进去，再提交评估。</p>
          </div>
          <span class="rs-status pending">手动模式</span>
        </div>
        <el-table :data="manualChecks" style="width: 100%;">
          <el-table-column prop="title" label="检查项" width="200" />
          <el-table-column label="执行命令" min-width="280">
            <template #default="{ row }"><code class="rs-inline-code">{{ row.command }}</code></template>
          </el-table-column>
          <el-table-column prop="expected" label="期望" width="120" />
          <el-table-column label="实际输出" width="220">
            <template #default="{ row }"><el-input v-model="row.actual_output" size="small" placeholder="粘贴命令输出" /></template>
          </el-table-column>
        </el-table>
        <div class="rs-btn-row" style="margin-top: 12px;">
          <el-button type="primary" @click="submitEvaluation" :loading="evaluating">
            {{ evaluating ? '评估中…' : '提交评估' }}
          </el-button>
        </div>
      </section>

      <!-- 检查结果 -->
      <section v-if="scanResults.length" class="rs-block">
        <div class="rs-section">
          <h3 class="rs-section__title">检查结果 — {{ lastRunName }}</h3>
        </div>
        <div class="rs-mini-strip">
          <div class="rs-mini">
            <span class="rs-mini__label">通过</span>
            <span class="rs-mini__value rs-mini__value--success">{{ countStatus('pass') }}</span>
          </div>
          <div class="rs-mini">
            <span class="rs-mini__label">不合规</span>
            <span class="rs-mini__value rs-mini__value--danger">{{ countStatus('fail') }}</span>
          </div>
          <div class="rs-mini">
            <span class="rs-mini__label">警告</span>
            <span class="rs-mini__value rs-mini__value--warning">{{ countStatus('warn') }}</span>
          </div>
          <div class="rs-mini">
            <span class="rs-mini__label">跳过</span>
            <span class="rs-mini__value">{{ countStatus('skip') }}</span>
          </div>
        </div>
        <el-table :data="scanResults" style="width: 100%;">
          <el-table-column prop="title" label="检查项" min-width="240" />
          <el-table-column prop="category" label="分类" width="110" />
          <el-table-column label="结果" width="100">
            <template #default="{ row }">
              <span class="rs-status" :class="{ pass: 'done', fail: 'failed', warn: 'pending', skip: 'skipped' }[row.status] || 'skipped'">
                {{ { pass: '通过', fail: '不合规', warn: '警告', skip: '跳过' }[row.status] }}
              </span>
            </template>
          </el-table-column>
          <el-table-column label="等级" width="90">
            <template #default="{ row }"><span class="rs-sev" :class="row.severity">{{ row.severity }}</span></template>
          </el-table-column>
          <el-table-column prop="detail" label="详情" min-width="220">
            <template #default="{ row }"><span class="rs-cell-sub">{{ row.detail }}</span></template>
          </el-table-column>
        </el-table>
      </section>
    </template>

    <!-- ══════════ TLS / 国密探针 ══════════ -->
    <template v-else>
      <section class="rs-block">
        <div class="rs-section">
          <div>
            <h3 class="rs-section__title">探测目标 TLS 配置</h3>
            <p class="rs-section__hint">输入域名或 IP，返回证书信息、支持的协议与加密套件，并判断是否走国密算法。</p>
          </div>
          <el-button size="small" @click="loadOids">内置国密 OID 对照表</el-button>
        </div>
        <div class="rs-toolbar">
          <el-input v-model="tlsTarget" placeholder="example.com 或 10.0.0.1" style="width: 280px;" @keyup.enter="runTlsProbe" />
          <el-input-number v-model="tlsPort" :min="1" :max="65535" controls-position="right" style="width: 130px;" />
          <el-button type="primary" @click="runTlsProbe" :loading="tlsProbing">
            {{ tlsProbing ? '探测中…' : '开始探测' }}
          </el-button>
        </div>

        <RsState
          v-if="tlsError"
          state="error"
          :error="tlsError"
          title="探测失败"
          inline
          @retry="runTlsProbe"
        />
        <RsState
          v-else-if="!tlsResult"
          state="empty"
          title="还没有探测结果"
          description="填上目标点「开始探测」。若目标只开了国密 TLS，标准浏览器会连不上，但这里能探到。"
          inline
          bare
        />

        <template v-else>
          <div class="rs-mini-strip" style="margin-top: 12px;">
            <div class="rs-mini">
              <span class="rs-mini__label">是否国密</span>
              <span
                class="rs-mini__value"
                :class="isGuomi ? 'rs-mini__value--success' : 'rs-mini__value--warning'"
                style="font-size: var(--rs-fs-h3)"
              >{{ isGuomi ? '是' : '否' }}</span>
            </div>
            <div class="rs-mini">
              <span class="rs-mini__label">证书主体</span>
              <span class="rs-fact__value rs-mono" style="font-size: var(--rs-fs-meta)">{{ certField('subject') || '—' }}</span>
            </div>
            <div class="rs-mini">
              <span class="rs-mini__label">到期时间</span>
              <span class="rs-fact__value rs-mono" style="font-size: var(--rs-fs-meta)">{{ certField('not_after') || certField('expires') || '—' }}</span>
            </div>
            <div class="rs-mini">
              <span class="rs-mini__label">签名算法</span>
              <span class="rs-fact__value rs-mono" style="font-size: var(--rs-fs-meta)">{{ certField('signature_algorithm') || certField('sig_alg') || '—' }}</span>
            </div>
          </div>

          <!-- 后端返回结构可能随版本变化：认识的字段做摘要，剩下的一律列出来，不漏信息 -->
          <div class="rs-section" style="margin-top: 8px;">
            <h3 class="rs-section__title">完整返回</h3>
            <span class="rs-section__hint">原样展示探测结果，便于截图留证</span>
          </div>
          <pre class="rs-code">{{ prettyResult }}</pre>
        </template>
      </section>

      <!-- OID 对照表 -->
      <section v-if="oids.length" class="rs-block">
        <div class="rs-section">
          <h3 class="rs-section__title">国密算法 OID 对照表</h3>
          <span class="rs-section__hint">{{ oids.length }} 条</span>
        </div>
        <el-table :data="oids" size="small" style="width: 100%;" max-height="320">
          <el-table-column label="OID" min-width="220">
            <template #default="{ row }"><span class="rs-mono">{{ row.oid || row.id || row.value }}</span></template>
          </el-table-column>
          <el-table-column label="算法 / 名称" min-width="200">
            <template #default="{ row }">{{ row.name || row.algorithm || row.label || '—' }}</template>
          </el-table-column>
          <el-table-column label="用途" min-width="160">
            <template #default="{ row }"><span class="rs-cell-sub">{{ row.usage || row.type || row.category || '—' }}</span></template>
          </el-table-column>
        </el-table>
      </section>
    </template>

    <!-- 执行检查对话框 -->
    <el-dialog v-model="showRun" :title="`执行基线检查 — ${runName}`" width="480px" class="rs-dialog--sm">
      <el-form label-width="90px">
        <el-form-item label="目标主机" required>
          <el-input v-model="runTarget" placeholder="IP 地址，如 192.168.1.100" />
        </el-form-item>
        <el-form-item label="SSH 端口">
          <el-input-number v-model="runPort" :min="1" :max="65535" />
        </el-form-item>
        <el-form-item label="认证方式">
          <el-radio-group v-model="runAuthType">
            <el-radio value="password">密码</el-radio>
            <el-radio value="key">密钥</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="用户名"><el-input v-model="runUser" placeholder="root" /></el-form-item>
        <el-form-item v-if="runAuthType === 'password'" label="密码">
          <el-input v-model="runPassword" type="password" show-password />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showRun = false">取消</el-button>
        <el-button type="primary" @click="runBaseline" :loading="running">
          {{ running ? '执行中…' : '开始检查' }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 检查项详情 -->
    <el-dialog v-model="showDetail" :title="detailName" width="800px" class="rs-dialog--lg">
      <el-table :data="detailItems" style="width: 100%;" max-height="60vh">
        <el-table-column prop="id" label="编号" width="110"><template #default="{ row }"><span class="rs-mono">{{ row.id }}</span></template></el-table-column>
        <el-table-column prop="category" label="分类" width="110" />
        <el-table-column prop="title" label="检查项" min-width="200" />
        <el-table-column label="等级" width="90">
          <template #default="{ row }"><span class="rs-sev" :class="row.severity">{{ row.severity }}</span></template>
        </el-table-column>
        <el-table-column label="检查命令" min-width="300">
          <template #default="{ row }"><code class="rs-inline-code">{{ row.check_command }}</code></template>
        </el-table-column>
      </el-table>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import { RsState } from '../components/ui'

const baselines = ref([]); const showDetail = ref(false); const detailName = ref(''); const detailItems = ref([])
const scanResults = ref([]); const lastRunName = ref('')
const showRun = ref(false); const running = ref(false)
const runKey = ref(''); const runName = ref('')
const runTarget = ref(''); const runPort = ref(22); const runAuthType = ref('password')
const runUser = ref('root'); const runPassword = ref('')
const manualChecks = ref([]); const evaluating = ref(false)

const loading = ref(true)
const mode = ref('baseline')

// ── TLS / 国密探针 ──
const tlsTarget = ref('')
const tlsPort = ref(443)
const tlsResult = ref(null)
const tlsError = ref('')
const tlsProbing = ref(false)
const oids = ref([])

/** 后端字段名可能有几种写法，这里做一次收敛，避免「有一个字段显示不出来」 */
const isGuomi = computed(() => {
  const r = tlsResult.value
  if (!r) return false
  return Boolean(r.is_gm ?? r.is_guomi ?? r.guomi ?? r.gm_detected ?? r.uses_sm)
})

const prettyResult = computed(() => {
  if (!tlsResult.value) return ''
  try { return JSON.stringify(tlsResult.value, null, 2) } catch { return String(tlsResult.value) }
})

function certField(name) {
  const r = tlsResult.value
  if (!r) return ''
  const cert = r.cert || r.certificate || r.cert_info || {}
  return cert[name] ?? r[name] ?? ''
}

const countStatus = (s) => scanResults.value.filter((r) => r.status === s).length

const load = async () => {
  loading.value = true
  try { const res = await api.get('/baseline/baselines'); baselines.value = res.items || [] }
  catch (e) { ElMessage.error(e.response?.data?.detail || '加载基线失败') }
  finally { loading.value = false }
}

const selectBaseline = async (key) => {
  const res = await api.get(`/baseline/baselines/${key}`)
  detailName.value = res.name; detailItems.value = res.items || []; showDetail.value = true
}

const openRunDialog = (key, name) => {
  runKey.value = key; runName.value = name; showRun.value = true
}

const runBaseline = async () => {
  if (!runTarget.value) { ElMessage.warning('请输入目标主机 IP'); return }
  running.value = true
  try {
    const res = await api.post(`/baseline/baselines/${runKey.value}/run`, {
      target: runTarget.value, port: runPort.value,
      auth_type: runAuthType.value, username: runUser.value,
      password: runPassword.value,
    })
    if (res.status === 'manual_mode') {
      manualChecks.value = (res.checks || []).map(c => ({ ...c, actual_output: '' }))
      lastRunName.value = runName.value
      showRun.value = false
      ElMessage.info('手动模式：请逐项执行检查命令并填写结果')
    } else {
      scanResults.value = res.results || []
      lastRunName.value = runName.value
      showRun.value = false
    }
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '执行失败')
  }
  finally { running.value = false }
}

const submitEvaluation = async () => {
  const results = manualChecks.value.map(c => ({ item_id: c.id, actual_output: c.actual_output || '' }))
  evaluating.value = true
  try {
    const res = await api.post('/baseline/baselines/evaluate', { baseline_key: runKey.value, results })
    scanResults.value = (res.results || []).map(r => ({
      ...r, status: r.passed ? 'pass' : 'fail',
    }))
    lastRunName.value = `${runName.value}（合规率 ${res.compliance_rate}%）`
    manualChecks.value = []
    ElMessage.success(`评估完成：${res.passed}/${res.total} 项合规`)
  } catch (e) { ElMessage.error(e.response?.data?.detail || '评估失败') }
  finally { evaluating.value = false }
}

const runTlsProbe = async () => {
  if (!tlsTarget.value.trim()) { ElMessage.warning('请输入目标域名或 IP'); return }
  tlsProbing.value = true
  tlsError.value = ''
  tlsResult.value = null
  try {
    tlsResult.value = await api.post('/tools/tls-probe', { target: tlsTarget.value.trim(), port: tlsPort.value })
  } catch (e) {
    tlsError.value = e.response?.data?.detail || e.message || '探测失败'
  } finally { tlsProbing.value = false }
}

const loadOids = async () => {
  try {
    const res = await api.get('/tools/tls-probe/oids')
    oids.value = res.items || res.oids || (Array.isArray(res) ? res : [])
  } catch (e) { ElMessage.error(e.response?.data?.detail || '加载 OID 表失败') }
}

onMounted(load)
</script>

<style scoped>
.rs-pick-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: var(--rs-space-12);
}

.rs-pick {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-6);
  padding: var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-pick .rs-btn-row { margin-top: auto; padding-top: var(--rs-space-8); }

.rs-pick__name { font-size: var(--rs-fs-h3); font-weight: 600; }

.rs-pick__meta { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.rs-block {
  padding: var(--rs-space-16);
  margin-bottom: var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.rs-inline-code {
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  color: var(--rs-accent);
  overflow-wrap: anywhere;
}

.rs-warn { padding: var(--rs-space-12); }
</style>