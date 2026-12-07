<template>
  <div class="mobile-scan">
    <div class="rs-page-head">
      <div class="rs-page-head__main">
        <h2 class="rs-page-head__title">小程序 / APP 静态分析</h2>
        <p class="rs-page-head__desc">
          上传 APK 或 wxapkg，提取 API 域名、硬编码密钥、权限与加固特征。
          纯本地解析，不调用 jadx、不上传外网。
        </p>
      </div>
      <div class="rs-page-head__actions">
        <el-button @click="showRules = true">检测规则</el-button>
      </div>
    </div>

    <div class="rs-tool-grid">
      <!-- 左侧：上传常驻 -->
      <section class="rs-tool-pane">
        <div class="rs-tool-pane__head">
          <h3 class="rs-tool-pane__title">安装包</h3>
          <p class="rs-tool-pane__hint">
            支持 .apk / .wxapkg，最大 200MB。能拿到域名、密钥、权限、SDK；
            拿不到方法体 —— 抓包与动态验证需要真机加 pinning 绕过。
          </p>
        </div>

        <input ref="fileInput" type="file" accept=".apk,.wxapkg" class="ms-file" @change="onFile" />
        <button
          type="button"
          class="ms-drop"
          @click="$refs.fileInput.click()"
          @dragover.prevent
          @drop.prevent="onDrop"
        >
          <span class="ms-drop__main">{{ file ? file.name : '点击选择或拖入文件' }}</span>
          <span class="ms-drop__sub">
            {{ file ? (file.size / 1024 / 1024).toFixed(2) + ' MB' : '支持 .apk / .wxapkg' }}
          </span>
        </button>

        <el-button type="primary" :loading="running" :disabled="!file" @click="scan">
          {{ running ? '分析中…' : '开始分析' }}
        </el-button>

        <!-- 静态分析最长要 120 秒：必须说清在做什么、大概还要多久 -->
        <RsProgress
          v-if="running"
          phase="解包并静态分析"
          :percent="null"
          :eta-seconds="120"
          :started-at="startedAt"
          note="会解包、扫密钥与配置、比对检测规则。包越大越久，最长 120 秒。"
        />

        <p v-if="scanError" class="rs-tool-pane__error" role="alert">{{ scanError }}</p>
      </section>

      <!-- 右侧：结论 -->
      <section class="rs-tool-pane rs-tool-pane--result">
        <RsState
          v-if="!result && !scanError"
          state="empty"
          title="还没有分析结果"
          description="选一个安装包点「开始分析」。会给出风险摘要、硬编码密钥、业务域名、权限和加固特征 —— 这些都是写报告要用的取证材料。"
          inline
          bare
        />

        <template v-else-if="result">
          <div class="ms-verdict">
            <div class="ms-verdict__head">
              <strong>{{ result.headline }}</strong>
              <span class="rs-status" :class="result.risk_count ? 'failed' : 'done'">{{ result.risk_count }} 项风险</span>
              <span class="rs-cell-sub">{{ result.type === 'apk' ? 'APK' : '小程序包' }}</span>
              <ImportToProject source="mobile_scan" :payload="result" class="ms-verdict__import" />
            </div>
            <ul class="ms-verdict__list">
              <li v-for="(r, i) in result.risks" :key="i">{{ r }}</li>
            </ul>
          </div>

          <div class="ms-grid">
            <div class="ms-kv"><span>文件</span><b>{{ result.filename }}</b></div>
            <div class="ms-kv"><span>大小</span><b>{{ (result.package_size / 1024).toFixed(0) }} KB</b></div>
            <div v-if="result.type === 'apk'" class="ms-kv"><span>DEX</span><b>{{ result.dex_count }} 个</b></div>
            <div v-if="result.type === 'apk'" class="ms-kv"><span>Native</span><b>{{ result.native_libs.length }} 个</b></div>
            <div v-if="result.type === 'wxapkg'" class="ms-kv"><span>包内文件</span><b>{{ result.file_count }} 个</b></div>
            <div v-if="result.appids && result.appids.length" class="ms-kv"><span>AppID</span><b>{{ result.appids.join(', ') }}</b></div>
          </div>

          <section v-if="result.secrets && result.secrets.length" class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">硬编码密钥（{{ result.secrets.length }}）</h3>
              <span class="rs-section__hint">能直接用的凭据，报告里要打码</span>
            </div>
            <el-table :data="result.secrets" size="small" class="rs-w-full">
              <el-table-column label="级别" width="90">
                <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
              </el-table-column>
              <el-table-column prop="type" label="类型" width="170" />
              <el-table-column label="命中内容">
                <template #default="{ row }"><code class="rs-mono rs-cell-sub">{{ row.match }}</code></template>
              </el-table-column>
            </el-table>
          </section>

          <section v-if="result.domains && result.domains.length" class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">API / 业务域名（{{ result.domains.length }}）</h3>
            </div>
            <div class="ms-chips">
              <span v-for="d in result.domains" :key="d.domain" class="ms-chip">
                {{ d.domain }}<span class="ms-chip__n">×{{ d.hits }}</span>
              </span>
            </div>
            <div v-if="result.ips && result.ips.length" class="rs-mt-8">
              <span class="rs-cell-sub">内置 IP：</span>
              <code v-for="ip in result.ips" :key="ip" class="rs-mono rs-cell-sub ms-ip">{{ ip }}</code>
            </div>
            <div v-if="result.urls && result.urls.length" class="rs-mt-12">
              <h4 class="ms-h4">完整 URL</h4>
              <div v-for="u in result.urls" :key="u" class="ms-url">{{ u }}</div>
            </div>
          </section>

          <section v-if="result.type === 'apk'" class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">权限（{{ result.permissions.length }}）</h3>
              <span class="rs-section__hint">危险 {{ result.dangerous_permissions.length }}</span>
            </div>
            <div class="ms-chips">
              <span
                v-for="p in result.permissions"
                :key="p"
                class="ms-chip"
                :class="{ 'is-danger': result.dangerous_permissions.includes(p) }"
              >{{ p.replace('android.permission.', '') }}</span>
            </div>
          </section>

          <section class="rs-block">
            <div class="rs-section">
              <h3 class="rs-section__title">其他特征</h3>
            </div>
            <div class="ms-grid">
              <div class="ms-kv"><span>第三方 SDK</span><b>{{ (result.sdks || []).join('、') || '未识别' }}</b></div>
              <div v-if="result.type === 'apk'" class="ms-kv"><span>加固</span><b>{{ (result.packers || []).join('、') || '未见加固特征' }}</b></div>
              <div v-if="result.type === 'apk'" class="ms-kv"><span>证书 pinning</span><b>{{ (result.ssl_pinning_hints || []).join('、') || '未见' }}</b></div>
              <div v-if="result.type === 'wxapkg'" class="ms-kv">
                <span>文件类型</span><b>{{ Object.entries(result.file_types || {}).map(([k, v]) => k + ' ' + v).join('、') }}</b>
              </div>
            </div>
            <p v-if="result.note" class="rs-hint">{{ result.note }}</p>
          </section>
        </template>
      </section>
    </div>

    <el-drawer v-model="showRules" title="检测规则" size="470px">
      <h4 class="ms-h4">密钥特征（{{ (rules.secret_patterns || []).length }}）</h4>
      <el-table :data="rules.secret_patterns || []" size="small" class="rs-w-full">
        <el-table-column label="级别" width="80">
          <template #default="{ row }"><span class="rs-sev" :class="row.level">{{ row.level }}</span></template>
        </el-table-column>
        <el-table-column prop="type" label="类型" />
      </el-table>
      <h4 class="ms-h4 rs-mt-16">识别加固</h4>
      <div class="ms-chips">
        <span v-for="p in rules.packers || []" :key="p" class="ms-chip">{{ p }}</span>
      </div>
      <h4 class="ms-h4 rs-mt-16">SDK 签名库</h4>
      <p class="rs-hint">{{ rules.sdk_signatures }} 条</p>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import api from '../stores/api'
import ImportToProject from '../components/ImportToProject.vue'
import { RsProgress, RsState } from '../components/ui'

const file = ref(null)
const running = ref(false)
const startedAt = ref(null)
const result = ref(null)
const scanError = ref('')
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
  scanError.value = ''
  try {
    const fd = new FormData()
    fd.append('file', file.value)
    result.value = await api.post('/tools/mobile-scan', fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 120000,
    })
  } catch (e) {
    scanError.value = e.response?.data?.detail || e.friendlyMessage || '分析失败'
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
.ms-file { display: none; }

.rs-tool-pane__error {
  margin: 0;
  font-size: var(--rs-fs-meta);
  line-height: var(--rs-lh-body);
  color: var(--rs-danger);
}

.ms-drop {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--rs-space-4);
  width: 100%;
  padding: var(--rs-space-32) var(--rs-space-16);
  background: var(--rs-bg-inset);
  border: 1px dashed var(--rs-border-strong);
  border-radius: var(--rs-r-3);
  cursor: pointer;
  font-family: inherit;
  transition: border-color var(--rs-dur-fast) var(--rs-ease-in),
    background-color var(--rs-dur-fast) var(--rs-ease-in);
}

.ms-drop:hover,
.ms-drop:focus-visible {
  outline: none;
  border-color: var(--rs-accent);
  background: var(--rs-accent-dim);
}

.ms-drop__main { font-size: var(--rs-fs-body); font-weight: 500; color: var(--rs-text-primary); }
.ms-drop__sub { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }

.ms-verdict {
  padding: var(--rs-space-12);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-2);
  background: var(--rs-bg-panel);
}

.ms-verdict__head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--rs-space-8);
}

.ms-verdict__import { margin-left: auto; }

.ms-verdict__list {
  margin: var(--rs-space-8) 0 0;
  padding-left: var(--rs-space-20);
  font-size: var(--rs-fs-body);
  line-height: var(--rs-lh-body);
  color: var(--rs-text-secondary);
}

.ms-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: var(--rs-space-12);
}

.ms-kv { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.ms-kv span { font-size: var(--rs-fs-meta); color: var(--rs-text-tertiary); }
.ms-kv b { font-size: var(--rs-fs-body); font-weight: 500; word-break: break-word; }

.ms-chips { display: flex; flex-wrap: wrap; gap: var(--rs-space-6); }

.ms-chip {
  display: inline-flex;
  align-items: center;
  gap: var(--rs-space-4);
  padding: 2px var(--rs-space-8);
  background: var(--rs-bg-panel);
  border: 1px solid var(--rs-border-subtle);
  border-radius: var(--rs-r-pill);
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
}

.ms-chip.is-danger {
  border-color: var(--rs-danger);
  color: var(--rs-danger);
}

.ms-chip__n { color: var(--rs-text-placeholder); font-size: var(--rs-fs-label); }

.ms-h4 {
  margin: var(--rs-space-8) 0 var(--rs-space-8);
  font-size: var(--rs-fs-body);
  font-weight: 600;
}

.ms-ip { margin-right: var(--rs-space-8); }

.ms-url {
  font-family: var(--rs-font-mono);
  font-size: var(--rs-fs-meta);
  color: var(--rs-text-secondary);
  word-break: break-all;
  line-height: 1.8;
}

@media (prefers-reduced-motion: reduce) {
  .ms-drop { transition: none; }
}
</style>