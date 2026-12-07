<template>
  <div class="mobile-scan">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">小程序 / APP 静态分析</h2>
        <p class="rs-page-head__desc">上传 APK 或 wxapkg，提取 API 域名、硬编码密钥、权限与加固特征</p>
      </div>
    </div>

    <el-alert type="info" :closable="false" show-icon
      title="纯本地解析，不上传外网"
      description="不调用 jadx：直接读 DEX/AXML 字符串池做特征匹配。能拿到域名、密钥、权限、SDK；拿不到方法体。抓包与动态验证需真机 + pinning 绕过。"
      style="margin-bottom: 20px" />

    <div class="card" style="padding: 20px">
      <input type="file" accept=".apk,.wxapkg" ref="fileInput" style="display:none" @change="onFile" />
      <div class="drop" @click="$refs.fileInput.click()" @dragover.prevent @drop.prevent="onDrop">
        <div class="drop-main">{{ file ? file.name : '点击选择或拖入文件' }}</div>
        <div class="drop-sub">
          {{ file ? (file.size / 1024 / 1024).toFixed(2) + ' MB' : '支持 .apk / .wxapkg，最大 200MB' }}
        </div>
      </div>
      <div style="margin-top: 14px">
        <el-button type="primary" :loading="running" :disabled="!file" @click="scan">
          {{ running ? '分析中…' : '开始分析' }}
        </el-button>
        <el-button @click="showRules = true">检测规则</el-button>
      </div>
      <!-- 静态分析最长要 120 秒：必须说清在做什么、大概还要多久 -->
      <RsProgress
        v-if="running"
        phase="解包并静态分析"
        :percent="null"
        :eta-seconds="120"
        :started-at="startedAt"
        note="会解包、扫密钥与配置、比对检测规则。包越大越久，最长 120 秒。"
        style="margin-top: 14px"
      />
    </div>

    <div v-if="result" style="margin-top: 16px">
      <div class="card verdict" style="padding: 18px 20px">
        <div class="v-head">
          <b>{{ result.headline }}</b>
          <el-tag :type="result.risk_count ? 'danger' : 'success'" size="small">
            {{ result.risk_count }} 项风险
          </el-tag>
          <el-tag size="small" effect="plain">{{ result.type === 'apk' ? 'APK' : '小程序包' }}</el-tag>
          <ImportToProject source="mobile_scan" :payload="result" style="margin-left: auto" />
        </div>
        <ul class="v-list">
          <li v-for="(r, i) in result.risks" :key="i">{{ r }}</li>
        </ul>
      </div>

      <div class="card grid" style="padding: 16px 20px; margin-top: 12px">
        <div class="kv"><span>文件</span><b>{{ result.filename }}</b></div>
        <div class="kv"><span>大小</span><b>{{ (result.package_size / 1024).toFixed(0) }} KB</b></div>
        <div v-if="result.type === 'apk'" class="kv"><span>DEX</span><b>{{ result.dex_count }} 个</b></div>
        <div v-if="result.type === 'apk'" class="kv"><span>Native</span><b>{{ result.native_libs.length }} 个</b></div>
        <div v-if="result.type === 'wxapkg'" class="kv"><span>包内文件</span><b>{{ result.file_count }} 个</b></div>
        <div v-if="result.appids && result.appids.length" class="kv"><span>AppID</span><b>{{ result.appids.join(', ') }}</b></div>
      </div>

      <div v-if="result.secrets && result.secrets.length" class="card" style="padding: 16px 20px; margin-top: 12px">
        <h4>硬编码密钥（{{ result.secrets.length }}）</h4>
        <el-table :data="result.secrets" size="small" style="width: 100%">
          <el-table-column label="级别" width="90">
            <template #default="{ row }">
              <el-tag :type="row.level === 'critical' ? 'danger' : 'warning'" size="small" effect="dark">{{ row.level }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="type" label="类型" width="160" />
          <el-table-column label="命中内容">
            <template #default="{ row }"><code class="mono">{{ row.match }}</code></template>
          </el-table-column>
        </el-table>
      </div>

      <div v-if="result.domains && result.domains.length" class="card" style="padding: 16px 20px; margin-top: 12px">
        <h4>API / 业务域名（{{ result.domains.length }}）</h4>
        <div class="chips">
          <el-tag v-for="d in result.domains" :key="d.domain" size="small" style="margin: 3px 6px 3px 0">
            {{ d.domain }}<span class="cnt"> ×{{ d.hits }}</span>
          </el-tag>
        </div>
        <div v-if="result.ips && result.ips.length" style="margin-top: 10px">
          <span class="sub">内置 IP：</span>
          <code v-for="ip in result.ips" :key="ip" class="mono ip">{{ ip }}</code>
        </div>
        <div v-if="result.urls && result.urls.length" style="margin-top: 12px">
          <h4 style="margin-bottom: 6px">完整 URL</h4>
          <div v-for="u in result.urls" :key="u" class="url">{{ u }}</div>
        </div>
      </div>

      <div v-if="result.type === 'apk'" class="card" style="padding: 16px 20px; margin-top: 12px">
        <h4>权限（{{ result.permissions.length }}，其中危险 {{ result.dangerous_permissions.length }}）</h4>
        <div class="chips">
          <el-tag v-for="p in result.permissions" :key="p" size="small"
            :type="result.dangerous_permissions.includes(p) ? 'danger' : 'info'"
            style="margin: 3px 6px 3px 0">{{ p.replace('android.permission.', '') }}</el-tag>
        </div>
      </div>

      <div class="card" style="padding: 16px 20px; margin-top: 12px">
        <h4>其他特征</h4>
        <div class="kv"><span>第三方 SDK</span><b>{{ (result.sdks || []).join('、') || '未识别' }}</b></div>
        <div v-if="result.type === 'apk'" class="kv"><span>加固</span><b>{{ (result.packers || []).join('、') || '未见加固特征' }}</b></div>
        <div v-if="result.type === 'apk'" class="kv"><span>证书 pinning</span><b>{{ (result.ssl_pinning_hints || []).join('、') || '未见' }}</b></div>
        <div v-if="result.type === 'wxapkg'" class="kv"><span>文件类型</span><b>{{ Object.entries(result.file_types || {}).map(([k,v]) => k + ' ' + v).join('、') }}</b></div>
      </div>

      <div class="card" style="padding: 12px 20px; margin-top: 12px">
        <span class="sub">{{ result.note }}</span>
      </div>
    </div>

    <el-drawer v-model="showRules" title="检测规则" size="470px">
      <h4>密钥特征（{{ (rules.secret_patterns || []).length }}）</h4>
      <el-table :data="rules.secret_patterns || []" size="small" style="width: 100%">
        <el-table-column label="级别" width="80">
          <template #default="{ row }">
            <el-tag :type="row.level === 'critical' ? 'danger' : 'warning'" size="small">{{ row.level }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="type" label="类型" />
      </el-table>
      <h4 style="margin-top: 18px">识别加固</h4>
      <div class="chips">
        <el-tag v-for="p in rules.packers || []" :key="p" size="small" style="margin: 3px">{{ p }}</el-tag>
      </div>
      <h4 style="margin-top: 18px">SDK 签名库</h4>
      <div class="sub">{{ rules.sdk_signatures }} 条</div>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'
import { RsProgress } from '../components/ui'

const file = ref(null)
const running = ref(false)
const startedAt = ref(null)
const result = ref(null)
const showRules = ref(false)
const rules = ref({})

function setFile(f) {
  if (!f) return
  if (!/\.(apk|wxapkg)$/i.test(f.name)) { ElMessage.warning('只支持 .apk / .wxapkg'); return }
  if (f.size > 200 * 1024 * 1024) { ElMessage.warning('超过 200MB'); return }
  file.value = f
  result.value = null
}

function onFile(e) { setFile(e.target.files?.[0]) }
function onDrop(e) { setFile(e.dataTransfer?.files?.[0]) }

async function scan() {
  if (!file.value) return
  running.value = true
  startedAt.value = Date.now()
  result.value = null
  try {
    const fd = new FormData()
    fd.append('file', file.value)
    result.value = await api.post('/tools/mobile-scan', fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 120000,
    })
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '分析失败')
  } finally {
    running.value = false
    startedAt.value = null
  }
}

onMounted(async () => {
  try { rules.value = await api.get('/tools/mobile-scan/rules') } catch {}
})
</script>

<style scoped>
.mobile-scan { max-width: 1100px; }
.page-head { display: flex; align-items: baseline; gap: 12px; margin-bottom: 16px; }
.page-head .hint, .sub { color: var(--rs-text-secondary); font-size: 13px; }
.drop { border: 1px dashed var(--rs-border, var(--rs-border-subtle)); border-radius: 8px; padding: 34px 20px; text-align: center; cursor: pointer; transition: border-color .2s; }
.drop:hover { border-color: var(--rs-accent); }
.drop-main { font-size: 15px; margin-bottom: 6px; }
.drop-sub { font-size: 12px; color: var(--rs-text-secondary); }
.verdict { padding: 12px 14px; border-radius: var(--rs-r-2); background: var(--rs-bg-panel); border: 1px solid var(--rs-border-subtle); }
.v-head { display: flex; align-items: center; gap: 10px; font-size: 15px; margin-bottom: 10px; }
.v-list { margin: 0; padding-left: 20px; font-size: 13px; line-height: 1.9; color: var(--rs-text-secondary); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; }
.kv { display: flex; flex-direction: column; gap: 2px; font-size: 13px; }
.kv span { color: var(--rs-text-secondary); font-size: 12px; }
.chips { line-height: 2; }
.cnt { color: var(--rs-text-secondary); font-size: 11px; }
.mono { font-family: ui-monospace, monospace; font-size: 12px; }
.ip { margin-right: 8px; }
.url { font-family: ui-monospace, monospace; font-size: 12px; color: var(--rs-text-secondary); word-break: break-all; line-height: 1.8; }
h4 { margin: 0 0 8px; font-size: 14px; }
</style>