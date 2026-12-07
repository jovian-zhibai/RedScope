<template>
  <div class="lab-page">
    <div class="lab-head">
      <div>
        <h2 class="lab-title">靶场自检</h2>
        <p class="lab-sub">
          用自己埋的漏洞验证扫描链路——洞是我们埋的，报出来才算数。
        </p>
      </div>
      <el-button :loading="loadingList" size="small" @click="load">刷新状态</el-button>
    </div>

    <el-alert
      v-if="error"
      type="error"
      :closable="false"
      :title="error"
      show-icon
      style="margin-bottom: 12px;"
    />

    <div class="lab-grid">
      <div v-for="lab in labs" :key="lab.name" class="lab-card">
        <div class="lab-card-head">
          <div>
            <div class="lab-name">{{ lab.display_name }}</div>
            <div class="lab-key">{{ lab.name }}</div>
          </div>
          <span class="lab-state" :class="'st-' + lab.state">{{ stateLabel(lab.state) }}</span>
        </div>

        <p class="lab-desc">{{ lab.description }}</p>

        <div class="lab-meta">
          <span class="lab-tag">端口 {{ (lab.ports || []).join(' / ') }}</span>
          <span class="lab-tag">预期检出：{{ lab.expected_engine }}</span>
          <span v-if="lab.severity" class="lab-tag sev" :class="'sev-' + lab.severity">
            {{ lab.severity }}
          </span>
        </div>

        <div class="lab-actions">
          <el-button
            size="small"
            :loading="busy === lab.name + ':up'"
            :disabled="lab.state === 'running'"
            @click="up(lab.name)"
          >启动</el-button>
          <el-button
            size="small"
            :loading="busy === lab.name + ':down'"
            :disabled="lab.state !== 'running'"
            @click="down(lab.name)"
          >停止</el-button>
          <el-button
            type="primary"
            size="small"
            :loading="busy === lab.name + ':verify'"
            @click="verify(lab.name)"
          >{{ busy === lab.name + ':verify' ? '自检中' : '自检' }}</el-button>
        </div>
        <!-- 自检是长操作（起靶场 + 真扫一轮，2-5 分钟）。
             之前只有按钮转圈，用户不知道在干什么，也不知道要等多久。 -->
        <div v-if="busy === lab.name + ':verify'" class="lab-hint">
          正在启动靶场并真扫一轮，约 2-5 分钟，请勿关闭页面
        </div>

        <!-- 自检结果 -->
        <div v-if="results[lab.name]" class="lab-result">
          <div class="lab-verdict" :class="results[lab.name].verified ? 'ok' : 'bad'">
            {{ results[lab.name].verdict }}
          </div>
          <div v-if="results[lab.name].scan_id" class="lab-result-meta">
            扫描任务 #{{ results[lab.name].scan_id }} ·
            目标 {{ results[lab.name].target }} ·
            引擎 {{ results[lab.name].engine }}
          </div>
          <ul v-if="results[lab.name].findings && results[lab.name].findings.length" class="lab-findings">
            <li v-for="(f, i) in results[lab.name].findings" :key="i">
              <span class="f-sev" :class="'sev-' + f.severity">{{ f.severity }}</span>
              {{ f.title }}
            </li>
          </ul>
        </div>
      </div>
    </div>

    <div v-if="!loadingList && !labs.length && !error" class="lab-empty">
      没有可用靶场。检查 scan-runner 是否在跑（它负责起靶场容器）。
    </div>
  </div>
</template>

<script setup>
import { onMounted, reactive, ref } from 'vue'
import api from '../stores/api.js'

const labs = ref([])
const loadingList = ref(false)
const busy = ref('')
const error = ref('')
const results = reactive({})

function stateLabel(s) {
  return { running: '运行中', exited: '已停止', created: '已创建', not_created: '未启动' }[s] || s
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
      error.value = `${name} 已启动但端口未就绪，稍等几秒再点自检`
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
  try {
    // 自检会起靶场、跑真实扫描（可能几分钟），单独放宽超时
    const res = await api.post(`/labs/${name}/verify`, {}, { timeout: 600000 })
    results[name] = res
    await load()
  } catch (e) {
    error.value = e?.response?.data?.detail || e.message || '自检失败'
  } finally {
    busy.value = ''
  }
}

onMounted(load)
</script>

<style scoped>
.lab-page { padding: 4px; }
.lab-head { display: flex; align-items: flex-start; justify-content: space-between; margin-bottom: 14px; }
.lab-title { margin: 0; font-size: 16px; font-weight: 700; }
.lab-sub { margin: 4px 0 0; font-size: 12px; color: var(--rs-text-secondary, #8b8d98); }

.lab-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 12px; }

.lab-card { border: 1px solid var(--rs-border, #2a2f3a); border-radius: 6px; padding: 14px; }
.lab-card-head { display: flex; justify-content: space-between; align-items: flex-start; }
.lab-name { font-size: 14px; font-weight: 600; }
.lab-key { font-size: 11px; color: var(--rs-text-secondary, #8b8d98); font-family: var(--rs2-mono, monospace); }
.lab-state { font-size: 11px; padding: 2px 7px; border-radius: 3px; }
.st-running { background: #30a46c22; color: #30a46c; }
.st-exited, .st-created { background: #f5a62322; color: #f5a623; }
.st-not_created { background: #8b8d9822; color: #8b8d98; }

.lab-desc { margin: 10px 0; font-size: 12px; line-height: 1.7; color: var(--rs-text-secondary, #8b8d98); }

.lab-meta { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.lab-tag { font-size: 11px; padding: 1px 6px; border-radius: 3px; background: rgba(255,255,255,0.05); color: var(--rs-text-secondary, #8b8d98); }
.sev-critical { background: #e5484d22; color: #e5484d; }
.sev-high { background: #f76b1522; color: #f76b15; }
.sev-medium { background: #f5a62322; color: #f5a623; }
.sev-low { background: #30a46c22; color: #30a46c; }

.lab-actions { display: flex; gap: 6px; }

.lab-result { margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--rs-border, #2a2f3a); }
.lab-verdict { font-size: 12px; font-weight: 600; padding: 6px 8px; border-radius: 4px; }
.lab-verdict.ok { background: #30a46c18; color: #30a46c; }
.lab-verdict.bad { background: #e5484d18; color: #e5484d; }
.lab-result-meta { margin-top: 6px; font-size: 11px; color: var(--rs-text-secondary, #8b8d98); }
.lab-findings { margin: 8px 0 0; padding-left: 16px; font-size: 12px; line-height: 1.9; }
.f-sev { font-size: 10px; padding: 0 4px; border-radius: 2px; margin-right: 4px; }

.lab-empty { padding: 28px; text-align: center; color: var(--rs-text-secondary, #8b8d98); font-size: 13px; }

.lab-hint {
  margin-top: 8px;
  font-size: 11px;
  color: var(--rs-text-secondary, #8b8d98);
  padding: 6px 8px;
  background: rgba(255, 193, 7, 0.08);
  border-left: 2px solid rgba(255, 193, 7, 0.6);
  border-radius: 2px;
}
</style>
