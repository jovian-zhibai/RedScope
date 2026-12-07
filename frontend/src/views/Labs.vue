<template>
  <div>
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">靶场自检</h2>
        <p class="rs-page-head__desc">
          用自己埋的漏洞验证扫描链路 —— 洞是我们埋的，扫出来才算数。
          一次自检会起容器、真扫一轮、再自动清理，整个过程 2–5 分钟。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button :loading="loadingList" @click="load">刷新状态</el-button>
      </div>
    </div>

    <div v-if="error" class="rs-banner rs-banner--danger">
      <span class="rs-banner__label">出错了</span>
      <span class="rs-banner__text">{{ error }}</span>
    </div>

    <RsState
      v-if="loadingList && !labs.length"
      state="loading"
      loading-title="正在读取靶场状态…"
      inline
    />

    <RsState
      v-else-if="!labs.length"
      state="empty"
      title="没有可用靶场"
      description="靶场由 scan-runner 负责拉起容器。检查 scan-runner 是否在运行，再看服务端日志。"
      action-text="重新加载"
      inline
      @retry="load"
    />

    <div v-else class="lab-grid">
      <article v-for="lab in labs" :key="lab.name" class="lab-card">
        <header class="lab-card__head">
          <div class="lab-card__id">
            <h3 class="lab-card__name">{{ lab.display_name }}</h3>
            <span class="lab-card__key rs-mono">{{ lab.name }}</span>
          </div>
          <span class="rs-status" :class="lab.state === 'running' ? 'done' : lab.state === 'not_created' ? 'skipped' : 'pending'">
            {{ stateLabel(lab.state) }}
          </span>
        </header>

        <p class="lab-card__desc">{{ lab.description }}</p>

        <div class="lab-card__meta">
          <span class="rs-engine-tag">端口 {{ (lab.ports || []).join(' / ') }}</span>
          <span class="rs-engine-tag">预期检出 {{ lab.expected_engine }}</span>
          <span v-if="lab.severity" class="rs-sev" :class="lab.severity === 'critical' ? 'critical' : lab.severity === 'high' ? 'high' : lab.severity === 'medium' ? 'medium' : 'low'">
            {{ lab.severity }}
          </span>
        </div>

        <div class="lab-card__actions">
          <el-button size="small" :loading="busy === lab.name + ':up'" :disabled="lab.state === 'running'" @click="up(lab.name)">
            启动
          </el-button>
          <el-button size="small" :loading="busy === lab.name + ':down'" :disabled="lab.state !== 'running'" @click="down(lab.name)">
            停止
          </el-button>
          <el-button type="primary" size="small" :loading="busy === lab.name + ':verify'" @click="verify(lab.name)">
            {{ busy === lab.name + ':verify' ? '自检中…' : '自检' }}
          </el-button>
        </div>

        <!-- 自检是长操作（2-5 分钟）：阶段 + 已用 + 预估 + 可以离开 -->
        <RsProgress
          v-if="busy === lab.name + ':verify'"
          :phase="verifyPhase(lab.name)"
          :percent="verifyPercent(lab.name)"
          :eta-seconds="240"
          :started-at="verifyStart[lab.name]"
          note="会真的跑一轮扫描，结束后自动清理容器。"
          style="margin-top: 12px;"
        />

        <div v-if="results[lab.name]" class="lab-result">
          <div class="lab-result__verdict" :class="results[lab.name].verified ? 'is-ok' : 'is-bad'">
            {{ results[lab.name].verdict }}
          </div>
          <div class="lab-result__meta rs-mono">
            <span v-if="results[lab.name].scan_id">任务 #{{ results[lab.name].scan_id }}</span>
            <span>目标 {{ results[lab.name].target }}</span>
            <span>引擎 {{ results[lab.name].engine }}</span>
          </div>
          <ul v-if="results[lab.name].findings && results[lab.name].findings.length" class="lab-result__findings">
            <li v-for="(f, i) in results[lab.name].findings" :key="i">
              <span class="rs-sev" :class="f.severity === 'critical' ? 'critical' : f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'medium' : 'low'">
                {{ f.severity }}
              </span>
              <span>{{ f.title }}</span>
            </li>
          </ul>
        </div>
      </article>
    </div>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import api from '../stores/api.js'
import { RsState, RsProgress } from '../components/ui'

const labs = ref([])
const loadingList = ref(true)
const busy = ref('')
const error = ref('')
const results = reactive({})
// 每个靶场的自检开始时间，给进度组件算「已用 / 预计剩余」
const verifyStart = reactive({})

function stateLabel(s) {
  return { running: '运行中', exited: '已停止', created: '已创建', not_created: '未启动' }[s] || s
}

/** 阶段按耗时估算，说清楚「现在在干什么」，而不是只说百分比 */
function verifyPhase(name) {
  const t = verifyStart[name] ? (Date.now() - verifyStart[name]) / 1000 : 0
  if (t < 45) return '起靶场容器'
  if (t < 150) return '真扫一轮'
  if (t < 210) return '收集结果'
  return '清理容器'
}

function verifyPercent(name) {
  const t = verifyStart[name] ? (Date.now() - verifyStart[name]) / 1000 : 0
  return Math.min(95, Math.round((t / 240) * 100))
}

async function load() {
  loadingList.value = true
  error.value = ''
  try {
    const res = await api.get('/labs')
    labs.value = res.items || []
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '加载靶场失败'
  } finally {
    loadingList.value = false
  }
}

async function up(name) {
  busy.value = name + ':up'
  error.value = ''
  try {
    const res = await api.post(`/labs/${name}/up`)
    if (res.status === 'started_not_ready') {
      error.value = `${name} 已启动但端口还没就绪，等几秒再点自检`
    }
    await load()
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '启动失败'
  } finally {
    busy.value = ''
  }
}

async function down(name) {
  busy.value = name + ':down'
  error.value = ''
  try {
    await api.post(`/labs/${name}/down`)
    delete results[name]
    await load()
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '停止失败'
  } finally {
    busy.value = ''
  }
}

async function verify(name) {
  busy.value = name + ':verify'
  error.value = ''
  verifyStart[name] = Date.now()
  try {
    // 自检会起靶场、跑真实扫描（可能几分钟），单独放宽超时
    const res = await api.post(`/labs/${name}/verify`, {}, { timeout: 600000 })
    results[name] = res
    await load()
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '自检失败'
  } finally {
    delete verifyStart[name]
    busy.value = ''
  }
}

onMounted(load)
</script>

<style scoped>
.lab-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
  gap: var(--rs-space-12);
}

.lab-card {
  display: flex;
  flex-direction: column;
  padding: var(--rs-space-16);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  box-shadow: var(--rs-card-shadow);
}

.lab-card__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--rs-space-8);
}

.lab-card__id { min-width: 0; }

.lab-card__name {
  font-size: var(--rs-fs-h3);
  font-weight: 600;
  line-height: var(--rs-lh-tight);
  color: var(--rs-text-primary);
}

.lab-card__key {
  display: block;
  margin-top: 2px;
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.lab-card__desc {
  margin: var(--rs-space-12) 0;
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

.lab-card__meta {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-6);
  margin-bottom: var(--rs-space-12);
}

.lab-card__actions {
  display: flex;
  gap: var(--rs-space-8);
  margin-top: auto;
}

.lab-result {
  margin-top: var(--rs-space-12);
  padding-top: var(--rs-space-12);
  border-top: 1px solid var(--rs-border-subtle);
}

.lab-result__verdict {
  padding: var(--rs-space-6) var(--rs-space-8);
  border-radius: var(--rs-r-1);
  font-size: var(--rs-fs-meta);
  font-weight: 600;
}

.lab-result__verdict.is-ok {
  background: var(--rs-success-dim);
  color: var(--rs-success);
}

.lab-result__verdict.is-bad {
  background: var(--rs-danger-dim);
  color: var(--rs-danger);
}

.lab-result__meta {
  display: flex;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
  margin-top: var(--rs-space-6);
  font-size: var(--rs-fs-label);
  color: var(--rs-text-tertiary);
}

.lab-result__findings {
  margin: var(--rs-space-8) 0 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: var(--rs-space-4);
}

.lab-result__findings li {
  display: flex;
  align-items: center;
  gap: var(--rs-space-6);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
}
</style>