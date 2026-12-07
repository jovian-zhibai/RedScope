<template>
  <div class="ai">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">AI 安全助手</h2>
        <p class="rs-page-head__desc">
          漏洞分析、扫描策略推荐、攻击路径推导、自然语言查询。
          这一页依赖大模型：没在「系统设置 → 系统配置」填 LLM API Key 时，下面会明确提示，不会编答案。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-select v-model="projectId" placeholder="关联项目（可选）" clearable class="rs-w-200">
          <el-option v-for="p in projects" :key="p.id" :value="p.id" :label="p.name" />
        </el-select>
        <el-button :disabled="!messages.length" @click="clearChat">清空对话</el-button>
      </div>
    </div>

    <div v-if="llmReady === false" class="rs-banner rs-banner--warning">
      <span class="rs-banner__label">AI 未配置</span>
      <span class="rs-banner__text">
        对话、扫描推荐、攻击路径、自然语言查询都需要大模型。先去系统配置填 LLM API Key。
      </span>
      <el-button size="small" type="primary" @click="$router.push('/v2/settings')">去配置</el-button>
    </div>

    <div class="ai-grid">
      <!-- ── 对话主区 ── -->
      <section class="ai-chat" aria-label="与 AI 助手的对话">
        <div ref="messagesRef" class="ai-chat__log">
          <RsState
            v-if="!messages.length"
            state="empty"
            title="从一个具体问题开始"
            description="带上主机、端口、组件版本会得到更具体的回答。下面几条是现场最常问的。"
            inline
            bare
          >
            <template #actions>
              <div class="ai-quick">
                <button
                  v-for="q in quickQuestions"
                  :key="q"
                  type="button"
                  class="ai-quick__item"
                  @click="sendMessage(q)"
                >{{ q }}</button>
              </div>
            </template>
          </RsState>

          <article
            v-for="(msg, i) in messages"
            :key="i"
            class="ai-msg"
            :class="`is-${msg.role}`"
          >
            <header class="ai-msg__head">
              <span class="ai-msg__who">{{ msg.role === 'user' ? '我' : '助手' }}</span>
              <span class="ai-msg__time rs-mono">{{ msg.time }}</span>
              <span v-if="msg.role === 'assistant' && msg.degraded" class="rs-status pending">规则引擎</span>
            </header>
            <div v-if="msg.notice" class="ai-msg__notice">
              <span>{{ msg.content }}</span>
              <el-button size="small" @click="$router.push('/v2/settings')">去配置</el-button>
            </div>
            <div v-else class="ai-msg__body">{{ msg.content }}</div>
            <button
              v-if="msg.role === 'assistant' && msg.failed"
              type="button"
              class="ai-msg__retry"
              @click="resend(msg)"
            >重新发送</button>
          </article>

          <p v-if="thinking" class="ai-thinking" role="status">
            <span class="ai-thinking__dot" aria-hidden="true" />
            正在生成回答…
          </p>
        </div>

        <div class="ai-composer">
          <textarea
            v-model="input"
            class="ai-composer__input"
            rows="3"
            placeholder="描述现象或直接提问。Enter 发送，Shift+Enter 换行"
            :disabled="thinking"
            @keydown.enter.exact.prevent="sendMessage()"
          />
          <div class="ai-composer__foot">
            <span class="ai-composer__hint">历史最近 10 轮会一起发给模型</span>
            <el-button
              type="primary"
              :disabled="!input.trim() || thinking"
              :loading="thinking"
              @click="sendMessage()"
            >发送</el-button>
          </div>
        </div>
      </section>

      <!-- ── 工具侧栏 ── -->
      <aside class="ai-rail" aria-label="AI 工具">
        <section class="ai-card">
          <header class="ai-card__head">
            <h3 class="ai-card__title">智能扫描推荐</h3>
            <span class="ai-card__hint">按资产指纹推荐引擎与模板</span>
          </header>
          <el-select v-model="scanProjectId" placeholder="选择项目" size="small" class="ai-card__field">
            <el-option v-for="p in projects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
          <el-button
            type="primary"
            size="small"
            class="ai-card__action"
            :loading="recommending"
            @click="getRecommendation"
          >获取推荐</el-button>

          <p v-if="recommendError" class="ai-card__error" role="alert">{{ recommendError }}</p>
          <ul v-else-if="recommendations.length" class="ai-recos">
            <li v-for="r in recommendations" :key="r.tool" class="ai-reco">
              <div class="ai-reco__head">
                <span class="ai-reco__tool">{{ r.tool }}</span>
                <span class="rs-status" :class="r.priority <= 1 ? 'running' : 'pending'">P{{ r.priority }}</span>
              </div>
              <p class="ai-reco__reason">{{ r.reason }}</p>
              <div v-if="r.templates?.length" class="ai-reco__tags">
                <span v-for="t in r.templates.slice(0, 3)" :key="t" class="ai-reco__tag">{{ t }}</span>
              </div>
            </li>
          </ul>
        </section>

        <section class="ai-card">
          <header class="ai-card__head">
            <h3 class="ai-card__title">攻击路径推导</h3>
            <span class="ai-card__hint">从已有漏洞与控制点推演</span>
          </header>
          <el-select v-model="attackProjectId" placeholder="选择项目" size="small" class="ai-card__field">
            <el-option v-for="p in projects" :key="p.id" :value="p.id" :label="p.name" />
          </el-select>
          <el-button
            type="primary"
            size="small"
            class="ai-card__action"
            :loading="inferring"
            @click="inferAttackPath"
          >推导攻击路径</el-button>

          <p v-if="attackError" class="ai-card__error" role="alert">{{ attackError }}</p>
          <pre v-else-if="attackPath" class="ai-path">{{ attackPath }}</pre>
        </section>

        <section class="ai-card">
          <header class="ai-card__head">
            <h3 class="ai-card__title">自然语言查询</h3>
            <span class="ai-card__hint">例如「上周的严重漏洞」</span>
          </header>
          <el-input
            v-model="nlQuery"
            placeholder="用一句话描述要找什么"
            size="small"
            class="ai-card__field"
            @keyup.enter="runNLQuery"
          />
          <el-button
            size="small"
            class="ai-card__action"
            :loading="querying"
            :disabled="!nlQuery.trim()"
            @click="runNLQuery"
          >查询</el-button>

          <p v-if="queryError" class="ai-card__error" role="alert">{{ queryError }}</p>
          <template v-else-if="nlResults.length">
            <p class="ai-card__hint">{{ nlDescription }} · {{ nlResults.length }} 条</p>
            <ul class="ai-results">
              <li v-for="r in nlResults.slice(0, 10)" :key="r.id" class="ai-result">
                <span v-if="r.severity" class="rs-sev" :class="r.severity">{{ r.severity }}</span>
                <span class="rs-ellipsis">{{ r.title || r.host }}</span>
              </li>
            </ul>
          </template>
          <p v-else-if="queryDone" class="ai-card__hint">没有匹配的条目。</p>
        </section>
      </aside>
    </div>
  </div>
</template>

<script setup>
import { nextTick, onMounted, ref } from 'vue'
import api from '../stores/api'
import { RsState } from '../components/ui'

const messages = ref([])
const input = ref('')
const thinking = ref(false)
const messagesRef = ref(null)
const projects = ref([])
const projectId = ref(null)

const scanProjectId = ref(null)
const recommendations = ref([])
const recommending = ref(false)
const recommendError = ref('')

const attackProjectId = ref(null)
const attackPath = ref('')
const inferring = ref(false)
const attackError = ref('')

const nlQuery = ref('')
const nlResults = ref([])
const nlDescription = ref('')
const querying = ref(false)
const queryError = ref('')
const queryDone = ref(false)

// null = 还不知道；false = 后端明确说没配 Key
const llmReady = ref(null)

const quickQuestions = [
  '帮我检查配置',
  '如何检测 SQL 注入？',
  '发现 Tomcat 8.5，推荐哪些 PoC？',
  'Spring Boot Actuator 暴露怎么利用？',
  'NTLM Relay 攻击步骤？',
  'CTF: 帮我分析这道 Web 题',
]

onMounted(async () => {
  try { const res = await api.get('/projects'); projects.value = res.items || [] } catch { /* 项目列表拿不到不影响对话 */ }

  // 一进来就说清「配没配」，不要等用户发完第一条消息才告诉他 AI 不可用。
  // 非管理员拿不到系统配置（403），那就保持未知，等接口回调再判断。
  try {
    const cfg = await api.get('/auth/settings/system')
    llmReady.value = !!cfg?.llm_api_key
  } catch { /* 403 或无权限：保持 null */ }
})

const now = () => new Date().toLocaleTimeString()

const scrollToBottom = async () => {
  await nextTick()
  if (messagesRef.value) messagesRef.value.scrollTop = messagesRef.value.scrollHeight
}

const sendMessage = async (text) => {
  const msg = (text ?? input.value).trim()
  if (!msg || thinking.value) return
  input.value = ''
  messages.value.push({ role: 'user', content: msg, time: now() })
  await scrollToBottom()
  await requestReply(msg)
}

/** 把请求和「发消息」拆开：失败后重试不需要再插一条用户消息 */
const requestReply = async (msg) => {
  thinking.value = true
  try {
    const history = messages.value
      .filter((m) => !m.failed)
      .slice(-10)
      .map((m) => ({ role: m.role, content: m.content }))
    const res = await api.post('/ai/chat', { message: msg, project_id: projectId.value, history })
    llmReady.value = !res.requires_config
    messages.value.push({
      role: 'assistant',
      content: res.reply,
      time: now(),
      // 只有「AI 没配」的占位回复算提示；规则分支（检查配置）是真回答，
      // 但来源要标明 —— 用户有权知道这句是规则给的还是模型给的。
      notice: !!res.requires_config && !res.fallback,
      degraded: !!res.fallback,
    })
  } catch (e) {
    // 失败就标成失败，不要伪装成「助手的回答」
    messages.value.push({
      role: 'assistant',
      content: e.response?.data?.detail || e.friendlyMessage || 'AI 请求失败，请检查 LLM API 配置。',
      time: now(),
      failed: true,
    })
  } finally {
    thinking.value = false
    await scrollToBottom()
  }
}

const resend = async (msg) => {
  const idx = messages.value.indexOf(msg)
  const prevUser = [...messages.value.slice(0, idx)].reverse().find((m) => m.role === 'user')
  messages.value.splice(idx, 1)
  if (prevUser) await requestReply(prevUser.content)
}

const clearChat = () => { messages.value = [] }

const getRecommendation = async () => {
  if (!scanProjectId.value) { recommendError.value = '先选一个项目'; return }
  recommending.value = true
  recommendError.value = ''
  recommendations.value = []
  try {
    const res = await api.post(`/projects/${scanProjectId.value}/ai/recommend-scan`)
    if (res.requires_config) llmReady.value = false
    recommendations.value = res.recommendations || []
    // 先看后端给的原因（没配 Key / 模型报错），再看是不是真的没数据 ——
    // 之前不管什么原因都显示「暂无资产指纹」，把配置问题说成数据问题。
    if (res.error) recommendError.value = res.error
    else if (!recommendations.value.length) recommendError.value = '暂无推荐：这个项目还没有可用的资产指纹，先跑一轮扫描。'
  } catch (e) {
    recommendError.value = e.response?.data?.detail || e.friendlyMessage || '推荐失败'
  } finally { recommending.value = false }
}

const inferAttackPath = async () => {
  if (!attackProjectId.value) { attackError.value = '先选一个项目'; return }
  inferring.value = true
  attackError.value = ''
  attackPath.value = ''
  try {
    const res = await api.post(`/projects/${attackProjectId.value}/ai/attack-path`)
    if (res.requires_config) {
      llmReady.value = false
      attackError.value = res.message || 'AI 未配置：攻击路径推导需要大模型。'
      return
    }
    attackPath.value = res.attack_path || '暂无可推导的攻击路径 —— 需要至少一个 Web 端口和一条可利用漏洞。'
  } catch (e) {
    attackError.value = e.response?.data?.detail || e.friendlyMessage || '推导失败'
  } finally { inferring.value = false }
}

const runNLQuery = async () => {
  if (!nlQuery.value.trim()) return
  querying.value = true
  queryError.value = ''
  queryDone.value = false
  try {
    const res = await api.post('/ai/query', { message: nlQuery.value, project_id: projectId.value })
    if (res.requires_config) {
      llmReady.value = false
      queryError.value = res.error || 'AI 未配置：自然语言查询需要大模型。'
      return
    }
    if (res.error) { queryError.value = res.error; return }
    nlResults.value = res.results || []
    nlDescription.value = res.description || ''
    queryDone.value = true
  } catch (e) {
    queryError.value = e.response?.data?.detail || e.friendlyMessage || '查询失败'
  } finally { querying.value = false }
}
</script>

<style scoped>
.ai { display: flex; flex-direction: column; }

.ai-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 340px;
  gap: var(--rs-space-16);
  align-items: start;
}

/* ── 对话 ── */
.ai-chat {
  display: flex;
  flex-direction: column;
  min-height: 0;
  height: calc(100vh - var(--rs-topbar-h) - 190px);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-3);
  box-shadow: var(--rs-card-shadow);
  overflow: hidden;
}

.ai-chat__log {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: var(--rs-space-16);
}

.ai-quick {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
  justify-content: center;
  max-width: 460px;
}

.ai-quick__item {
  padding: var(--rs-space-6) var(--rs-space-12);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-pill);
  color: var(--rs-text-secondary);
  font-family: inherit;
  font-size: var(--rs-fs-meta);
  cursor: pointer;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    color var(--rs-dur-fast) var(--rs-ease-in);
}

.ai-quick__item:hover { border-color: var(--rs-accent); color: var(--rs-accent); }

.ai-msg { margin-bottom: var(--rs-space-16); }

.ai-msg__head {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  margin-bottom: var(--rs-space-4);
}

.ai-msg__who {
  font-size: var(--rs-fs-meta);
  font-weight: 600;
  color: var(--rs-text-secondary);
}

.ai-msg__time { font-size: var(--rs-fs-label); color: var(--rs-text-placeholder); }

.ai-msg__body {
  padding: var(--rs-space-12);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  background: var(--rs-bg-panel);
  font-size: var(--rs-fs-body);
  line-height: var(--rs-lh-body);
  white-space: pre-wrap;
  word-break: break-word;
}

.ai-msg.is-user .ai-msg__body {
  background: var(--rs-accent-dim);
  border-color: transparent;
}

.ai-msg__notice {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-12);
  padding: var(--rs-space-12);
  border: 1px solid var(--rs-warning);
  border-radius: var(--rs-r-2);
  background: var(--rs-warning-dim);
  font-size: var(--rs-fs-body);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-primary);
}

.ai-msg__retry {
  margin-top: var(--rs-space-6);
  padding: 0;
  background: none;
  border: none;
  color: var(--rs-accent);
  font-family: inherit;
  font-size: var(--rs-fs-meta);
  cursor: pointer;
  text-decoration: underline;
}

.ai-thinking {
  display: flex;
  align-items: center;
  gap: var(--rs-space-8);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-tertiary);
}

.ai-thinking__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--rs-accent);
  animation: ai-pulse 1.1s var(--rs-ease-in) infinite;
}

@keyframes ai-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.25; }
}

.ai-composer {
  flex: none;
  border-top: 1px solid var(--rs-border-subtle);
  padding: var(--rs-space-12) var(--rs-space-16);
  background: var(--rs-bg-panel);
}

.ai-composer__input {
  width: 100%;
  resize: vertical;
  min-height: 60px;
  padding: var(--rs-space-8) var(--rs-space-12);
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  color: var(--rs-text-primary);
  font-family: var(--rs-font-sans);
  font-size: var(--rs-fs-body);
  line-height: var(--rs-lh-body);
}

.ai-composer__input:focus {
  outline: none;
  border-color: var(--rs-border-focus);
  box-shadow: var(--rs-shadow-glow);
}

.ai-composer__input::placeholder { color: var(--rs-text-placeholder); }

.ai-composer__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--rs-space-12);
  margin-top: var(--rs-space-8);
}

.ai-composer__hint { font-size: var(--rs-fs-label); color: var(--rs-text-tertiary); }

/* ── 侧栏工具卡 ── */
.ai-rail {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-12);
}

.ai-card {
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-8);
  padding: var(--rs-space-12);
  background: var(--rs-bg-card);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-3);
  box-shadow: var(--rs-card-shadow);
}

.ai-card__head { display: flex; flex-direction: column; gap: 2px; }

.ai-card__title { margin: 0; font-size: var(--rs-fs-h3); font-weight: 600; }

.ai-card__hint { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.ai-card__field { width: 100%; }

.ai-card__action { width: 100%; }

.ai-card__error {
  margin: 0;
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-danger);
}

.ai-recos { display: flex; flex-direction: column; gap: var(--rs-space-8); margin: 0; padding: 0; list-style: none; }

.ai-reco {
  padding: var(--rs-space-8);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
}

.ai-reco__head { display: flex; align-items: center; justify-content: space-between; gap: var(--rs-space-8); }

.ai-reco__tool { font-size: var(--rs-fs-body); font-weight: 600; }

.ai-reco__reason {
  margin: var(--rs-space-4) 0 0;
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

.ai-reco__tags { display: flex; flex-wrap: wrap; gap: var(--rs-space-4); margin-top: var(--rs-space-6); }

.ai-reco__tag {
  padding: 0 6px;
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-pill);
  color: var(--rs-text-tertiary);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-label);
}

.ai-path {
  max-height: 240px;
  overflow-y: auto;
  margin: 0;
  padding: var(--rs-space-8);
  background: var(--rs-bg-inset);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  color: var(--rs-text-secondary);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  white-space: pre-wrap;
}

.ai-results { display: flex; flex-direction: column; gap: var(--rs-space-4); margin: 0; padding: 0; list-style: none; }

.ai-result {
  display: flex;
  align-items: center;
  gap: var(--rs-space-6);
  min-width: 0;
  padding: var(--rs-space-4) 0;
  border-bottom: 1px solid var(--rs-border-subtle);
  font-size: var(--rs-fs-meta);
}

@media (max-width: 1180px) {
  .ai-grid { grid-template-columns: minmax(0, 1fr); }
  .ai-chat { height: 62vh; }
}

@media (min-width: 1680px) {
  .ai-grid { grid-template-columns: minmax(0, 1fr) 400px; }
}

@media (prefers-reduced-motion: reduce) {
  .ai-thinking__dot { animation: none; }
  .ai-quick__item { transition: none; }
}
</style>