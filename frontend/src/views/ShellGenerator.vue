<template>
  <div class="shell-gen">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">反弹 Shell 生成器</h2>
        <p class="rs-page-head__desc">只生成字符串，不执行任何东西</p>
      </div>
    </div>

    <el-alert
      type="warning"
      :closable="false"
      show-icon
      title="仅限已获书面授权的测试环境"
      description="在未授权的系统上使用反弹 Shell 可能构成犯罪。生成前请确认你手上的授权范围。"
      class="rs-mb-16"
    />

    <div class="card form-card">
      <el-form :inline="true" label-width="80px">
        <el-form-item label="回连 IP">
          <el-input v-model="ip" placeholder="你的监听机 IP" class="rs-w-200" />
        </el-form-item>
        <el-form-item label="端口">
          <el-input-number v-model="port" :min="1" :max="65535" controls-position="right" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="kind" class="rs-w-220" filterable>
            <el-option-group
              v-for="g in grouped"
              :key="g.cat"
              :label="g.cat"
            >
              <el-option
                v-for="o in g.items"
                :key="o.id"
                :label="o.name"
                :value="o.id"
              />
            </el-option-group>
          </el-select>
        </el-form-item>
        <el-form-item label="编码">
          <el-radio-group v-model="encoding">
            <el-radio-button value="none">原文</el-radio-button>
            <el-radio-button value="base64">Base64</el-radio-button>
            <el-radio-button value="url">URL</el-radio-button>
          </el-radio-group>
        </el-form-item>
      </el-form>

      <div v-if="currentNote" class="note">说明：{{ currentNote }}</div>

      <div class="result">
        <div class="result-head">
          <span>生成的命令</span>
          <el-button size="small" type="primary" plain @click="copy(command)">复制</el-button>
        </div>
        <pre class="code">{{ command || '（填入 IP 和端口）' }}</pre>
      </div>

      <div v-if="encoded && encoding !== 'none'" class="result">
        <div class="result-head">
          <span>编码后（{{ encoding }}）</span>
          <el-button size="small" type="primary" plain @click="copy(encoded)">复制</el-button>
        </div>
        <pre class="code">{{ encoded }}</pre>
        <div class="decode-hint" v-if="encoding === 'base64'">
          目标端解码：<code>echo BASE64 | base64 -d | bash</code>
        </div>
      </div>
    </div>

    <div class="card form-card">
      <div class="result-head rs-mb-12">
        <span>监听命令（在你自己的机器上跑）</span>
        <el-select v-model="listenerKind" size="small" class="rs-w-220">
          <el-option v-for="l in listenerOptions" :key="l.id" :label="l.name" :value="l.id" />
        </el-select>
      </div>
      <pre class="code">{{ listenerCmd }}</pre>
      <el-button size="small" plain @click="copy(listenerCmd)">复制</el-button>
    </div>

    <div class="card tips">
      <h4>用的时候注意</h4>
      <ul>
        <li><b>优先试 socat</b>：交互体验最好，有 PTY，方向键和 Ctrl-C 都正常。</li>
        <li><b>/dev/tcp 是 bash 特性</b>：目标如果只有 sh/dash，bash -i 那条会失败，改用 nc 或 python。</li>
        <li><b>nc 的 -e 经常被编译时去掉</b>：先试 <code>nc -h | grep -q -- -e</code>，没有就用 mkfifo 那条。</li>
        <li><b>PowerShell 引号地狱</b>：能选 Base64 版就用 Base64 版，明文那条约 500 字符，粘进命令行容易断。</li>
        <li><b>拿到 shell 先升级 TTY</b>：<code>python3 -c 'import pty;pty.spawn("/bin/bash")'</code>，否则没法用 vim/less。</li>
      </ul>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, watch, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'

const ip = ref('')
const port = ref(4444)
const kind = ref('bash')
const encoding = ref('none')
const options = ref([])
const command = ref('')
const encoded = ref('')
const currentNote = ref('')
const listenerKind = ref('rlwrap')
const listenerCmd = ref('')

const listenerOptions = [
  { id: 'rlwrap', name: 'rlwrap + nc（推荐）' },
  { id: 'nc', name: 'nc -lvnp' },
  { id: 'ncat', name: 'ncat -lvnp' },
  { id: 'socat', name: 'socat（带 PTY）' },
  { id: 'msf', name: 'Metasploit handler' },
]

const grouped = computed(() => {
  const map = {}
  for (const o of options.value) {
    (map[o.category] ||= []).push(o)
  }
  return Object.entries(map).map(([cat, items]) => ({ cat, items }))
})

async function loadOptions() {
  try {
    const res = await api.get('/tools/reverse-shell/options')
    options.value = res.items || []
  } catch {
    ElMessage.error('加载模板失败')
  }
}

async function generate() {
  if (!ip.value) { command.value = ''; encoded.value = ''; return }
  try {
    const res = await api.get('/tools/reverse-shell', {
      params: { ip: ip.value, port: port.value, kind: kind.value, encoding: encoding.value },
    })
    if (res.error) { ElMessage.error(res.error); return }
    command.value = res.command
    encoded.value = res.encoded
    currentNote.value = res.note || ''
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '生成失败')
  }
}

async function loadListener() {
  try {
    const res = await api.get('/tools/listener', { params: { port: port.value, kind: listenerKind.value } })
    listenerCmd.value = res.command || ''
  } catch { listenerCmd.value = '' }
}

function copy(text) {
  if (!text) return
  navigator.clipboard.writeText(text).then(
    () => ElMessage.success('已复制'),
    () => ElMessage.warning('复制失败，请手动选中'),
  )
}

watch([ip, port, kind, encoding], generate)
watch([port, listenerKind], loadListener)
onMounted(() => { loadOptions(); loadListener() })
</script>

<style scoped>
/* el-alert 的 .el-alert.is-light 比单个工具类更具体，margin 会被它吃掉 */
.shell-gen :deep(.el-alert) { margin-bottom: var(--rs-space-16); }

.shell-gen { width: 100%; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint { color: var(--rs-text-secondary); font-size: 13px; }
.form-card { padding: 20px; }
.note { color: var(--rs-text-secondary); font-size: 13px; margin-bottom: 12px; }
.result { margin-top: 16px; }
.result-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; font-size: 13px; color: var(--rs-text-secondary); }
.code { background: var(--rs-bg-inset); border: 1px solid var(--rs-border-subtle); border-radius: 6px; padding: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-all; margin: 0; }
.decode-hint { margin-top: 8px; font-size: 12px; color: var(--rs-text-secondary); }
.tips { padding: 16px 20px; margin-top: 16px; }
.tips h4 { margin: 0 0 8px; font-size: 14px; }
.tips ul { margin: 0; padding-left: 20px; font-size: 13px; line-height: 1.8; color: var(--rs-text-secondary); }
</style>